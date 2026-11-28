"""Building ASH's image with buildah, and handing it to podman to run.

``run_ash_container(build_engine=BuildEngine.BUILDAH)`` builds the image with
``buildah build --layers`` and runs the scan in podman, which reads the image buildah
wrote because the two share one containers/storage. These tests pin:

* The commands buildah is started with, one build at a time. Its words are the
  runner's, in the runner's order, with ``--layers`` right after ``build`` because
  buildah's default is no layer cache, and with no buildx, layer cache, build context
  or image format of ASH's own. A custom containerfile is built with ``--layers`` and
  ``--pull=missing``, so the ASH image its ``FROM`` names comes from the local store.
* Which program does which job: buildah builds, podman is the run engine unless
  another is named, and podman is asked whether it holds the image before the scan
  runs in it. ``OCI_RUNNER_WRAPPER`` prefixes every one of those commands.
* The two refusals: buildah asked for and not on PATH (exit 1), and a run engine other
  than podman (exit 3, before anything is built).
* buildah is a build engine only. It is never a runner candidate.

No container tool runs. ``run_cmd_direct`` is the one call that starts a program, and
a recorder takes its place.
"""

from __future__ import annotations

import os
from pathlib import Path
from subprocess import CalledProcessError
from typing import Any, Dict, List, Set

import pytest

from automated_security_helper.core.container_engine import ContainerEngine
from automated_security_helper.core.enums import BuildEngine, BuildTarget
from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.subprocess_utils import create_completed_process

pytestmark = pytest.mark.unit

#: Where the stand-in container tools sit. Nothing is installed there.
PROGRAMS = "/nonexistent/ash-test"

#: What ``BUILD_DATE_EPOCH`` reads in every command.
BUILD_DATE_EPOCH = 1700000000

#: The ``<layout dir>@<digest>`` value of ASH_BASE_OCI_LAYOUT, and its digest.
LAYOUT_DIGEST = "sha256:" + "b" * 64
LAYOUT = f"/layout@{LAYOUT_DIGEST}"

#: An ASH_BASE_IMAGE_OVERRIDE value: a digest-pinned image reference.
BASE_OVERRIDE = "registry.example/ash-base@sha256:" + "a" * 64

#: The Actions variables that turn the layer cache on for docker with buildx.
ACTIONS_CACHE = {
    "ACTIONS_RUNTIME_TOKEN": "token",
    "ACTIONS_RESULTS_URL": "https://results.example/",
}

#: The image a default build tags, and the one a custom containerfile is tagged.
IMAGE = "automated-security-helper:non-root"
CUSTOM_IMAGE = "automated-security-helper:custom"

#: Environment that would change the commands under test if the suite itself runs in
#: a job that exported it.
_SCRUBBED_ENV = (
    "CI",
    "IsCI",
    "ISCI",
    "CODEBUILD_BUILD_ID",
    "ASH_CONFIG",
    "ASH_IMAGE_NAME",
    "OCI_RUNNER",
    "OCI_RUNNER_WRAPPER",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_CACHE_URL",
    "ACTIONS_RESULTS_URL",
    "ASH_DISABLE_GHA_BUILD_CACHE",
    "ASH_GHA_BUILD_CACHE_EXPORT",
    "ASH_BASE_OCI_LAYOUT",
    "ASH_BASE_IMAGE_OVERRIDE",
    "BUILDAH_FORMAT",
    "BUILDAH_ISOLATION",
    "BUILDAH_LAYERS",
)


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------


@pytest.fixture
def installed() -> Set[str]:
    """The container tools this test's host has: docker, until a test says otherwise."""
    return {"docker"}


@pytest.fixture
def asked_for() -> List[str]:
    """The program names ASH looked for on PATH, in order."""
    return []


@pytest.fixture
def podman_answers() -> Dict[str, int]:
    """The exit status of ``podman image exists``: 0 for an image the store holds."""
    return {"exit": 0}


@pytest.fixture(autouse=True)
def commands(
    monkeypatch, tmp_path, installed, asked_for, podman_answers
) -> List[List[str]]:
    """Every command ASH would start, recorded instead of started.

    Each exits 0, except ``image exists``, which exits as ``podman_answers`` says and,
    as ``run_cmd_direct`` does under ``check=True``, raises when that is not 0.

    Applied to every test of the module, so that none looks for a program on the
    host's PATH: a host that has buildah, or a runner stub on its PATH, would answer
    a lookup this module means to answer from ``installed``.
    """
    seen: List[List[str]] = []

    def record(cmd_list, check=True, debug=False, shell=False, env=None):
        cmd = [str(item) for item in cmd_list if item is not None]
        seen.append(cmd)
        code = podman_answers["exit"] if cmd[-3:-1] == ["image", "exists"] else 0
        if check and code:
            raise CalledProcessError(code, cmd)
        return create_completed_process(args=cmd, returncode=code, stdout="", stderr="")

    def find(name: str) -> str | None:
        asked_for.append(name)
        return f"{PROGRAMS}/{name}" if name in installed else None

    monkeypatch.setattr(subprocess_utils, "get_host_uid", lambda: 1000)
    monkeypatch.setattr(subprocess_utils, "get_host_gid", lambda: 1000)
    monkeypatch.setattr(rac, "_find_runner", find)
    monkeypatch.setattr(rac, "_runner_supports_buildx", lambda _runner: False)
    monkeypatch.setattr(rac, "_build_date_epoch", lambda: BUILD_DATE_EPOCH)
    monkeypatch.setattr(rac, "_host_is_windows", lambda: False)
    monkeypatch.setattr(rac, "run_cmd_direct", record)
    monkeypatch.setattr(rac.platform, "machine", lambda: "x86_64")
    for name in _SCRUBBED_ENV:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "src").mkdir()
    monkeypatch.chdir(tmp_path)
    return seen


@pytest.fixture
def packaged(monkeypatch, tmp_path) -> Path:
    """The directory of the Dockerfile a pinned revision builds."""
    assets = tmp_path / "packaged-assets"
    assets.mkdir()
    (assets / "Dockerfile").write_text(
        "FROM scratch AS ci\nFROM scratch AS non-root\n", encoding="utf-8"
    )
    monkeypatch.setattr(rac, "ASH_ASSETS_DIR", assets)
    return assets


@pytest.fixture
def lookups(commands, monkeypatch) -> List[Any]:
    """The runner each run-engine lookup was asked for (None: any of the usual ones).

    The lookup still answers from the host's installed tools.
    """
    asked: List[Any] = []
    answer = rac._resolve_oci_runner

    def spy(oci_runner, quiet=False):
        asked.append(oci_runner)
        return answer(oci_runner, quiet)

    monkeypatch.setattr(rac, "_resolve_oci_runner", spy)
    return asked


def _argv(line: str) -> List[str]:
    """A command written the way a shell would write it: one word per space.

    ``@name`` stands for the stand-in tool of that name.
    """
    return [
        f"{PROGRAMS}/{word[1:]}" if word.startswith("@") else word
        for word in line.split()
    ]


def _shown(cmd: List[str], **places: Path) -> List[str]:
    """``cmd`` with each place's path as ``<name>``."""
    shown = []
    for word in cmd:
        text = word
        if os.path.isabs(word):
            resolved = Path(word).resolve()
            for name, root in places.items():
                root = root.resolve()
                if resolved == root or root in resolved.parents:
                    inside = resolved.relative_to(root).as_posix()
                    text = f"<{name}>" if inside == "." else f"<{name}>/{inside}"
                    break
        shown.append(text)
    return shown


def _the_image_the_run_uses(run: List[str]) -> str:
    """The image a ``run`` command names: the word before the container's ``ash``."""
    return run[run.index("ash") - 1]


# ---------------------------------------------------------------------------
# The commands buildah is started with, one build at a time
# ---------------------------------------------------------------------------


def _image(
    *,
    target: str = "non-root",
    tag: str | None = None,
    offline: bool = False,
    rulesets: str = "p/ci",
    after: str = "",
    program: str = "@buildah build --layers",
) -> str:
    """One build of ASH's Dockerfile, written the way a shell would write it.

    ``after`` is what follows the build date: ``--no-cache``, ``-q``, the base image
    redirect and the caller's own build arguments, just before the context.
    """
    name = tag or f"automated-security-helper:{target}"
    return (
        f"{program} --build-arg UID=1000 --build-arg GID=1000 "
        f"--tag {name} --target {target} "
        "--file <assets>/Dockerfile --build-arg INSTALL_ASH_REVISION=v3.7.0 "
        f"--build-arg OFFLINE={'YES' if offline else 'NO'} "
        f"--build-arg OFFLINE_SEMGREP_RULESETS={rulesets} "
        f"--build-arg BUILD_DATE_EPOCH={BUILD_DATE_EPOCH}{after} <assets>"
    )


def _custom(
    *,
    target: str | None = None,
    after: str = "",
    program: str = "@buildah build --layers --pull=missing",
) -> str:
    """The build of a custom containerfile on the ``ci`` image."""
    words = (
        f"{program} --tag {CUSTOM_IMAGE} --file <custom>/Containerfile "
        "--build-arg ASH_BASE_IMAGE=automated-security-helper:ci"
    )
    if target is not None:
        words += f" --target {target}"
    return f"{words}{after} <custom>"


def _build_case(
    case_id: str,
    *expected: str,
    kwargs: Dict[str, Any] | None = None,
    env: Dict[str, str] | None = None,
    containerfile: str | None = None,
):
    """One build: what is asked, the environment, and each command it starts."""
    return pytest.param(
        kwargs or {},
        env or {},
        containerfile,
        [_argv(line) for line in expected],
        id=case_id,
    )


_STAGES = "FROM scratch AS non-root\n"
_OVERRIDE = f" --build-arg BASE_IMAGE={BASE_OVERRIDE}"

BUILD_CASES = [
    _build_case("the-default-image", _image()),
    _build_case(
        "the-ci-stage",
        _image(target="ci"),
        kwargs={"build_target": BuildTarget.CI},
    ),
    _build_case(
        "offline-with-its-own-rulesets",
        _image(offline=True, rulesets="p/custom"),
        kwargs={"offline": True, "offline_semgrep_rulesets": "p/custom"},
    ),
    _build_case(
        "force-builds-without-the-cache",
        _image(after=" --no-cache"),
        kwargs={"force": True},
    ),
    _build_case("quiet", _image(after=" -q"), kwargs={"quiet": True}),
    _build_case(
        "force-and-quiet",
        _image(after=" --no-cache -q"),
        kwargs={"force": True, "quiet": True},
    ),
    _build_case(
        "the-callers-build-arguments-come-last",
        _image(after=" --build-arg FOO=bar --build-arg UID=2000"),
        kwargs={"custom_build_arg": ["FOO=bar", "UID=2000"]},
    ),
    _build_case(
        "the-base-image-override",
        _image(after=_OVERRIDE),
        env={"ASH_BASE_IMAGE_OVERRIDE": BASE_OVERRIDE},
    ),
    _build_case(
        "the-override-comes-before-the-callers-arguments",
        _image(after=f"{_OVERRIDE} --build-arg BASE_IMAGE=mine:1"),
        kwargs={"custom_build_arg": ["BASE_IMAGE=mine:1"]},
        env={"ASH_BASE_IMAGE_OVERRIDE": BASE_OVERRIDE},
    ),
    _build_case(
        "a-base-layout-adds-nothing-the-store-already-holds-it",
        _image(),
        env={"ASH_BASE_OCI_LAYOUT": LAYOUT},
    ),
    _build_case(
        "the-override-applies-beside-a-layout",
        _image(after=_OVERRIDE),
        env={"ASH_BASE_OCI_LAYOUT": LAYOUT, "ASH_BASE_IMAGE_OVERRIDE": BASE_OVERRIDE},
    ),
    _build_case(
        "the-image-format-and-isolation-are-the-environments-to-set",
        _image(),
        env={"BUILDAH_FORMAT": "docker", "BUILDAH_ISOLATION": "chroot"},
    ),
    _build_case(
        "the-image-name-from-the-environment",
        _image(tag="registry.example/ash:test"),
        env={"ASH_IMAGE_NAME": "registry.example/ash:test"},
    ),
    _build_case(
        "a-custom-containerfile-is-built-on-the-ci-stage",
        _image(target="ci"),
        _custom(),
        containerfile=_STAGES,
    ),
    _build_case(
        "a-custom-containerfile-stage-force-and-quiet",
        _image(target="ci", after=" --no-cache -q"),
        _custom(target="non-root", after=" --no-cache -q"),
        kwargs={"build_target": BuildTarget.NON_ROOT, "force": True, "quiet": True},
        containerfile=_STAGES,
    ),
    _build_case(
        "a-wrapper-prefixes-every-command",
        f"sudo -E {_image(target='ci')}",
        f"sudo -E {_custom()}",
        env={"OCI_RUNNER_WRAPPER": "sudo -E"},
        containerfile=_STAGES,
    ),
]

#: The two ways a caller can say which build engine it means.
SPELLINGS = [
    pytest.param(BuildEngine.BUILDAH, id="the-member"),
    pytest.param("buildah", id="its-value"),
]


@pytest.mark.parametrize("engine", SPELLINGS)
@pytest.mark.parametrize("kwargs, env, containerfile, expected", BUILD_CASES)
def test_buildah_starts_these_commands(
    kwargs,
    env,
    containerfile,
    expected,
    engine,
    commands,
    installed,
    packaged,
    monkeypatch,
    tmp_path,
):
    installed.clear()
    installed.add("buildah")
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    custom = tmp_path / "custom"
    if containerfile is not None:
        custom.mkdir()
        (custom / "Containerfile").write_text(containerfile, encoding="utf-8")
        kwargs = {**kwargs, "custom_containerfile": str(custom / "Containerfile")}
    kwargs = {"ash_revision_to_install": "v3.7.0", **kwargs}

    result = rac.run_ash_container(build=True, run=False, build_engine=engine, **kwargs)

    assert result.returncode == 0, result.stderr
    shown = [_shown(cmd, assets=packaged, custom=custom) for cmd in commands]
    assert shown == expected


@pytest.mark.parametrize("custom", [False, True], ids=["the-image", "and-a-custom-one"])
def test_every_build_carries_layers_right_after_build(
    custom, commands, installed, packaged, tmp_path
):
    """Without ``--layers`` buildah re-runs every step of every build, so each build
    names it in the same place."""
    installed.clear()
    installed.add("buildah")
    kwargs: Dict[str, Any] = {}
    if custom:
        (tmp_path / "Containerfile").write_text(_STAGES, encoding="utf-8")
        kwargs["custom_containerfile"] = str(tmp_path / "Containerfile")

    result = rac.run_ash_container(
        build=True,
        run=False,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
        **kwargs,
    )

    assert result.returncode == 0, result.stderr
    assert len(commands) == (2 if custom else 1)
    for cmd in commands:
        assert cmd[:3] == [f"{PROGRAMS}/buildah", "build", "--layers"]


def test_a_custom_build_names_the_pull_policy_the_base_build_leaves_alone(
    commands, installed, packaged, tmp_path
):
    """The custom file's ``FROM`` is an image only the local store holds; the base
    build's is a registry image, and buildah's own default pulls what is missing."""
    installed.clear()
    installed.add("buildah")
    (tmp_path / "Containerfile").write_text(_STAGES, encoding="utf-8")

    rac.run_ash_container(
        build=True,
        run=False,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
        custom_containerfile=str(tmp_path / "Containerfile"),
    )

    base, custom = commands
    assert not [word for word in base if word.startswith("--pull")]
    assert "--pull=missing" in custom


def test_no_image_format_or_isolation_flag_comes_from_ash(
    commands, installed, packaged, tmp_path
):
    """buildah's OCI default applies and BUILDAH_FORMAT is honored, and isolation and
    storage come from the environment the build inherits."""
    installed.clear()
    installed.add("buildah")
    (tmp_path / "Containerfile").write_text(_STAGES, encoding="utf-8")

    rac.run_ash_container(
        build=True,
        run=False,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
        custom_containerfile=str(tmp_path / "Containerfile"),
    )

    for cmd in commands:
        for word in ("--format", "--isolation", "--storage-driver", "--root"):
            assert word not in cmd


# ---------------------------------------------------------------------------
# No buildx, layer cache or build context, whatever the conditions for them are
# ---------------------------------------------------------------------------

BUILDX_WORDS = ("buildx", "--load", "--cache-from", "--cache-to", "--build-context")


def _actions_conditions(monkeypatch) -> None:
    """Every condition under which docker would build with buildx, the Actions cache and
    a base layout as a build context."""
    for name, value in ACTIONS_CACHE.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("ASH_BASE_OCI_LAYOUT", LAYOUT)
    monkeypatch.setattr(rac, "_runner_supports_buildx", lambda _runner: True)


def test_the_conditions_give_docker_buildx_a_cache_and_a_build_context(
    commands, installed, packaged, monkeypatch
):
    """The control of the test below: the runner engine, with these conditions."""
    installed.update({"buildah", "docker"})
    _actions_conditions(monkeypatch)

    result = rac.run_ash_container(
        build=True,
        run=False,
        oci_runner="docker",
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 0, result.stderr
    [build] = commands
    assert build[:3] == [f"{PROGRAMS}/docker", "buildx", "build"]
    for word in BUILDX_WORDS:
        assert word in build


def test_buildah_takes_no_buildx_cache_or_build_context_with_docker_the_run_engine(
    commands, installed, packaged, lookups, asked_for, monkeypatch
):
    """docker is named as the run engine and every condition for its buildx build is
    set. ``--no-run`` is the case that reaches buildah's own words: with no run there
    is no handoff and no run engine to find, so docker is never looked up and the
    refusal of a run engine other than podman does not apply."""
    installed.update({"buildah", "docker"})
    _actions_conditions(monkeypatch)

    result = rac.run_ash_container(
        build=True,
        run=False,
        oci_runner="docker",
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 0, result.stderr
    [build] = commands
    assert build[:3] == [f"{PROGRAMS}/buildah", "build", "--layers"]
    for word in BUILDX_WORDS:
        assert word not in build
    assert not [word for word in build if word.startswith(("type=gha", "BASE_IMAGE="))]
    assert lookups == []
    assert "docker" not in asked_for


# ---------------------------------------------------------------------------
# buildah builds, podman is the run engine, and podman is asked for the image first
# ---------------------------------------------------------------------------


def test_podman_is_the_run_engine_when_none_is_named(
    commands, installed, packaged, lookups
):
    """docker comes before podman in the usual order, and podman is tried first."""
    installed.update({"buildah", "docker", "podman"})

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 0, result.stderr
    buildah, podman = f"{PROGRAMS}/buildah", f"{PROGRAMS}/podman"
    assert [cmd[:2] for cmd in commands] == [
        [buildah, "build"],
        [podman, "image"],
        [podman, "run"],
    ]
    assert commands[1] == [podman, "image", "exists", IMAGE]
    assert _the_image_the_run_uses(commands[2]) == IMAGE
    assert lookups == ["podman"]


def test_a_podman_that_is_named_runs_it_too(commands, installed, packaged, lookups):
    installed.update({"buildah", "docker", "podman"})

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        oci_runner="podman",
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 0, result.stderr
    assert [cmd[:2] for cmd in commands] == [
        [f"{PROGRAMS}/buildah", "build"],
        [f"{PROGRAMS}/podman", "image"],
        [f"{PROGRAMS}/podman", "run"],
    ]
    assert lookups == ["podman"]


def test_the_build_is_buildahs_whichever_program_runs_the_scan(
    commands, installed, packaged
):
    """The build helpers get the build engine's program, never the run engine's."""
    installed.update({"buildah", "podman"})

    rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert commands[0][:3] == [f"{PROGRAMS}/buildah", "build", "--layers"]
    assert f"{PROGRAMS}/podman" not in commands[0]


def test_podman_is_asked_for_the_image_the_scan_will_run(
    commands, installed, packaged, monkeypatch, tmp_path
):
    """The custom image, when there is one: the name the run takes."""
    installed.update({"buildah", "podman"})
    (tmp_path / "Containerfile").write_text(_STAGES, encoding="utf-8")

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
        custom_containerfile=str(tmp_path / "Containerfile"),
    )

    assert result.returncode == 0, result.stderr
    assert [cmd[1] for cmd in commands] == ["build", "build", "image", "run"]
    assert commands[2][2:] == ["exists", CUSTOM_IMAGE]
    assert _the_image_the_run_uses(commands[3]) == CUSTOM_IMAGE


def test_podman_is_asked_for_an_image_the_environment_names(
    commands, installed, packaged, monkeypatch
):
    installed.update({"buildah", "podman"})
    monkeypatch.setenv("ASH_IMAGE_NAME", "registry.example/ash:test")

    rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert commands[1][-3:] == ["image", "exists", "registry.example/ash:test"]
    assert _the_image_the_run_uses(commands[2]) == "registry.example/ash:test"


def test_the_wrapper_is_on_every_buildah_and_podman_call(
    commands, installed, packaged, monkeypatch, tmp_path
):
    installed.update({"buildah", "podman"})
    monkeypatch.setenv("OCI_RUNNER_WRAPPER", "sudo -E")
    (tmp_path / "Containerfile").write_text(_STAGES, encoding="utf-8")

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
        custom_containerfile=str(tmp_path / "Containerfile"),
    )

    assert result.returncode == 0, result.stderr
    buildah, podman = f"{PROGRAMS}/buildah", f"{PROGRAMS}/podman"
    assert [cmd[:4] for cmd in commands] == [
        ["sudo", "-E", buildah, "build"],
        ["sudo", "-E", buildah, "build"],
        ["sudo", "-E", podman, "image"],
        ["sudo", "-E", podman, "run"],
    ]


def test_a_podman_that_does_not_hold_the_image_stops_the_run(
    commands, installed, packaged, podman_answers
):
    """Another storage.conf, another user, or a wrapper on one side only."""
    installed.update({"buildah", "podman"})
    podman_answers["exit"] = 1

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 1
    assert not rac.container_was_started(result)
    assert [cmd[1] for cmd in commands] == ["build", "image"]
    message = result.stderr
    assert IMAGE in message
    assert "exited with status 1" in message
    for cause in ("wrapper", "storage.conf", "user"):
        assert cause in message
    assert "--no-run" in message


@pytest.mark.parametrize("code", [1, 125])
def test_any_answer_but_zero_stops_the_run(
    code, commands, installed, packaged, podman_answers
):
    installed.update({"buildah", "podman"})
    podman_answers["exit"] = code

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 1
    assert f"exited with status {code}" in result.stderr
    assert "run" not in [cmd[1] for cmd in commands]


def test_there_is_no_handoff_without_a_run(commands, installed, packaged, lookups):
    installed.update({"buildah", "podman"})

    result = rac.run_ash_container(
        build=True,
        run=False,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 0, result.stderr
    assert [cmd[1] for cmd in commands] == ["build"]
    assert lookups == []


def test_the_runner_engine_has_no_handoff(commands, installed, packaged):
    """The control: the runner that builds the image runs the scan in it, and asks
    nobody whether it holds an image it just built."""
    installed.update({"podman"})

    rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        ash_revision_to_install="v3.7.0",
    )

    assert [cmd[1] for cmd in commands] == ["build", "run"]


# ---------------------------------------------------------------------------
# --no-build: the build engine is accepted and ignored
# ---------------------------------------------------------------------------


def test_a_build_engine_with_no_build_is_ignored(
    commands, installed, packaged, lookups, asked_for
):
    """The image is already there. The run engine is found as it is without a build
    engine, buildah is not looked for, and nothing is refused for being buildah's."""
    installed.update({"buildah", "docker", "podman"})

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=False,
        run=True,
        build_engine=BuildEngine.BUILDAH,
    )

    assert result.returncode == 0, result.stderr
    assert [cmd[:2] for cmd in commands] == [[f"{PROGRAMS}/docker", "run"]]
    assert lookups == [None]
    assert "buildah" not in asked_for


def test_a_missing_buildah_is_not_refused_when_nothing_is_built(
    commands, installed, packaged
):
    installed.update({"docker"})

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=False,
        run=True,
        build_engine=BuildEngine.BUILDAH,
    )

    assert result.returncode == 0, result.stderr
    assert [cmd[:2] for cmd in commands] == [[f"{PROGRAMS}/docker", "run"]]


def test_a_run_engine_other_than_podman_is_not_refused_when_nothing_is_built(
    commands, installed, packaged
):
    installed.update({"buildah", "docker"})

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=False,
        run=True,
        oci_runner="docker",
        build_engine=BuildEngine.BUILDAH,
    )

    assert result.returncode == 0, result.stderr
    assert [cmd[:2] for cmd in commands] == [[f"{PROGRAMS}/docker", "run"]]


# ---------------------------------------------------------------------------
# R10: buildah is asked for and is not on PATH
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("run", [False, True])
def test_buildah_missing_from_path_exits_1_and_starts_nothing(
    run, commands, installed, packaged, asked_for, monkeypatch
):
    installed.clear()
    installed.add("podman")
    monkeypatch.setattr(rac.platform, "system", lambda: "Linux")

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=run,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 1
    assert not rac.container_was_started(result)
    assert "buildah" in result.stderr
    assert "PATH" in result.stderr
    assert "Linux only" not in result.stderr
    assert "buildah" in asked_for
    assert commands == []


@pytest.mark.parametrize(
    "system, host",
    [("Darwin", "macOS"), ("Windows", "Windows")],
)
def test_a_host_buildah_does_not_run_on_is_told_so(
    system, host, commands, installed, packaged, monkeypatch
):
    installed.clear()
    monkeypatch.setattr(rac.platform, "system", lambda: system)

    result = rac.run_ash_container(
        build=True,
        run=False,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 1
    assert "buildah runs on Linux only" in result.stderr
    assert host in result.stderr
    assert commands == []


def test_a_linux_host_is_not_told_buildah_runs_on_linux_only(
    commands, installed, packaged, monkeypatch
):
    installed.clear()
    monkeypatch.setattr(rac.platform, "system", lambda: "Linux")

    result = rac.run_ash_container(
        build=True,
        run=False,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 1
    assert "Linux only" not in result.stderr


def test_the_runner_engine_does_not_look_for_buildah(
    commands, installed, packaged, asked_for
):
    """The control of the refusal: a host with no buildah builds with its runner."""
    result = rac.run_ash_container(
        build=True, run=False, ash_revision_to_install="v3.7.0"
    )

    assert result.returncode == 0, result.stderr
    assert "buildah" not in asked_for


# ---------------------------------------------------------------------------
# R11: a run engine other than podman is refused, before anything is built
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("runner", ["docker", "nerdctl", "finch", "/opt/bin/docker"])
def test_a_named_run_engine_other_than_podman_is_refused_before_any_lookup(
    runner, commands, installed, packaged, lookups
):
    installed.update({"buildah", "podman", "docker", "nerdctl", "finch"})

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        oci_runner=runner,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 3, result.stderr
    assert not rac.container_was_started(result)
    assert Path(runner).name in result.stderr
    assert "podman" in result.stderr
    assert "--no-run" in result.stderr
    assert lookups == []
    assert commands == []


def test_a_run_engine_the_usual_order_finds_is_refused_before_anything_is_built(
    commands, installed, packaged, lookups
):
    """No podman, so the usual order finds docker: the refusal comes after the lookup
    and before the build."""
    installed.update({"buildah", "docker"})

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 3, result.stderr
    assert not rac.container_was_started(result)
    assert "docker" in result.stderr
    assert "--no-run" in result.stderr
    assert lookups == ["podman", None]
    assert commands == []


def test_no_run_engine_at_all_is_the_error_a_host_with_no_runner_gets(
    commands, installed, packaged
):
    installed.clear()
    installed.add("buildah")

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 1
    assert result.stderr == "Unable to resolve an OCI runner"
    assert commands == []


def test_a_named_podman_that_is_not_installed_is_not_replaced(
    commands, installed, packaged, lookups
):
    installed.update({"buildah", "docker"})

    result = rac.run_ash_container(
        source_dir="src",
        output_dir="out",
        build=True,
        run=True,
        oci_runner="podman",
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 1
    assert result.stderr == "Unable to resolve an OCI runner"
    assert lookups == ["podman"]
    assert commands == []


def test_no_run_means_no_run_engine_to_refuse(commands, installed, packaged, lookups):
    installed.update({"buildah", "docker"})

    result = rac.run_ash_container(
        build=True,
        run=False,
        oci_runner="docker",
        build_engine=BuildEngine.BUILDAH,
        ash_revision_to_install="v3.7.0",
    )

    assert result.returncode == 0, result.stderr
    assert [cmd[1] for cmd in commands] == ["build"]
    assert lookups == []


def _refusal(**updates: Any):
    """``container_build_refusal`` for inputs that ask nothing else of it."""
    arguments: Dict[str, Any] = {
        "build": True,
        "build_target": None,
        "custom_containerfile": None,
        "container_uid": "1000",
        "container_gid": "1000",
        "ash_revision_to_install": None,
        "host_uid": 1000,
        "host_gid": 1000,
    }
    return rac.container_build_refusal(**{**arguments, **updates})


class TestTheRefusalIsMadeWithTheOtherBuildRefusals:
    @pytest.mark.parametrize("engine", SPELLINGS)
    @pytest.mark.parametrize("runner", ["docker", "nerdctl", "finch", "buildah"])
    def test_a_named_run_engine_other_than_podman(self, engine, runner):
        refusal = _refusal(build_engine=engine, oci_runner=runner, run=True)

        assert refusal is not None
        code, message = refusal
        assert code == 3
        assert runner in message
        assert "podman" in message
        assert "--no-run" in message

    @pytest.mark.parametrize("runner", ["podman", "/usr/bin/podman", "~/bin/podman"])
    def test_podman_by_any_spelling_is_not_refused(self, runner):
        assert _refusal(build_engine="buildah", oci_runner=runner, run=True) is None

    @pytest.mark.parametrize(
        "updates",
        [
            pytest.param({"run": False}, id="no-run"),
            pytest.param({"build": False}, id="no-build"),
            pytest.param({"oci_runner": None}, id="no-runner-named"),
            pytest.param({"oci_runner": ""}, id="an-empty-runner"),
            pytest.param({"build_engine": BuildEngine.RUNNER}, id="the-runner-engine"),
            pytest.param({"build_engine": "runner"}, id="the-runner-engines-value"),
            pytest.param({"build_engine": None}, id="no-engine-at-all"),
            pytest.param({"build_engine": "no-such-engine"}, id="an-engine-of-no-name"),
        ],
    )
    def test_nothing_else_is_refused(self, updates):
        arguments = {"build_engine": "buildah", "oci_runner": "docker", "run": True}

        assert _refusal(**{**arguments, **updates}) is None

    def test_a_call_that_asks_nothing_about_the_engine_is_not_refused(self):
        """What ``run_ash_scan`` asks today: the new inputs have defaults."""
        assert _refusal() is None

    def test_the_older_refusals_still_come_first(self):
        refusal = _refusal(
            build_engine="buildah", oci_runner="docker", run=True, container_uid="root"
        )

        assert refusal == (3, "Container UID must be a numeric value")


# ---------------------------------------------------------------------------
# _resolve_engines for buildah
# ---------------------------------------------------------------------------


class TestResolveEnginesForBuildah:
    def test_buildah_builds_and_podman_runs(self, installed, lookups, asked_for):
        installed.update({"buildah", "podman", "docker"})

        engines = rac._resolve_engines(BuildEngine.BUILDAH, None, build=True, run=True)

        assert engines == rac.ResolvedEngines(
            build_path=f"{PROGRAMS}/buildah",
            build_kind=BuildEngine.BUILDAH,
            run_path=f"{PROGRAMS}/podman",
        )
        assert lookups == ["podman"]
        assert asked_for == ["buildah", "podman"]

    def test_the_value_of_the_engine_is_taken_for_the_engine(self, installed):
        installed.update({"buildah"})

        engines = rac._resolve_engines("buildah", None, build=True, run=False)

        assert engines.build_kind is BuildEngine.BUILDAH

    def test_a_build_alone_finds_no_run_engine(self, installed, lookups):
        installed.update({"buildah"})

        engines = rac._resolve_engines(BuildEngine.BUILDAH, None, build=True, run=False)

        assert engines.build_path == f"{PROGRAMS}/buildah"
        assert engines.run_path is None
        assert lookups == []

    def test_a_run_alone_finds_no_buildah(self, installed, lookups, asked_for):
        installed.update({"docker", "podman"})

        engines = rac._resolve_engines(BuildEngine.BUILDAH, None, build=False, run=True)

        assert engines.build_path is None
        assert engines.run_path == f"{PROGRAMS}/docker"
        assert lookups == [None]
        assert "buildah" not in asked_for

    def test_neither_asks_nothing_of_the_host(self, installed, lookups, asked_for):
        installed.clear()

        engines = rac._resolve_engines(
            BuildEngine.BUILDAH, None, build=False, run=False
        )

        assert engines == rac.ResolvedEngines(
            build_path=None, build_kind=BuildEngine.BUILDAH, run_path=None
        )
        assert lookups == []
        assert asked_for == []

    def test_the_runner_the_caller_names_is_the_one_looked_up(self, installed, lookups):
        installed.update({"buildah", "nerdctl", "podman"})

        engines = rac._resolve_engines(
            BuildEngine.BUILDAH, "nerdctl", build=True, run=True
        )

        assert engines.run_path == f"{PROGRAMS}/nerdctl"
        assert lookups == ["nerdctl"]

    def test_the_usual_order_follows_podman(self, installed, lookups):
        installed.update({"buildah", "nerdctl", "finch"})

        engines = rac._resolve_engines(BuildEngine.BUILDAH, None, build=True, run=True)

        assert engines.run_path == f"{PROGRAMS}/finch"
        assert lookups == ["podman", None]

    def test_a_host_with_no_buildah_raises_the_error_callers_print(self, installed):
        installed.clear()
        installed.add("podman")

        with pytest.raises(RuntimeError, match="buildah is not on PATH"):
            rac._resolve_engines(BuildEngine.BUILDAH, None, build=True, run=True)

    def test_buildah_is_looked_up_before_any_run_engine(self, installed, asked_for):
        installed.clear()

        with pytest.raises(RuntimeError):
            rac._resolve_engines(BuildEngine.BUILDAH, None, build=True, run=True)

        assert asked_for == ["buildah"]

    def test_the_lookup_is_called_with_the_runner_name_alone(
        self, installed, monkeypatch
    ):
        """Callers replace the lookup with a function of that one argument."""
        installed.add("buildah")
        monkeypatch.setattr(rac, "_resolve_oci_runner", lambda oci_runner: "/stub/run")

        engines = rac._resolve_engines(BuildEngine.BUILDAH, None, build=True, run=True)

        assert engines.run_path == "/stub/run"

    def test_the_refusal_function_has_no_objection(self):
        assert rac.build_engine_refusal(BuildEngine.BUILDAH) is None
        assert rac.build_engine_refusal("buildah") is None


# ---------------------------------------------------------------------------
# buildah is a build engine and nothing else
# ---------------------------------------------------------------------------


class TestBuildahIsNotARunner:
    def test_it_is_not_a_runner_candidate(self):
        assert "buildah" not in rac._OCI_RUNNER_CANDIDATES
        assert rac._OCI_RUNNER_CANDIDATES == ["finch", "docker", "nerdctl", "podman"]

    def test_it_is_not_a_container_engine(self):
        assert {engine.value for engine in ContainerEngine} == {
            "docker",
            "podman",
            "none",
        }

    def test_a_host_with_only_buildah_has_no_runner(
        self, commands, installed, packaged
    ):
        """A candidate list that held buildah would run the scan in ``buildah run``."""
        installed.clear()
        installed.add("buildah")

        result = rac.run_ash_container(
            source_dir="src", output_dir="out", build=False, run=True
        )

        assert result.returncode == 1
        assert result.stderr == "Unable to resolve an OCI runner"
        assert commands == []

    def test_the_usual_lookup_never_names_it(self, installed, asked_for):
        installed.clear()

        with pytest.raises(RuntimeError):
            rac._resolve_oci_runner(None)

        assert asked_for == ["finch", "docker", "nerdctl", "podman"]
