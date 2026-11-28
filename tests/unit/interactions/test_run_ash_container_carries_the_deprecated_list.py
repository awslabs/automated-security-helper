"""run_ash_container carries a direct caller's deprecated ``scanners`` list.

Why this file exists
--------------------
``run_ash_container(scanners=[...])`` handed the names to the scan inside the
container in 3.8.0. The inner scan is no longer handed ``--scanners``, which would
print the deprecation line a second time, and the direct call then raised a
ValueError for any name: a call that worked in 3.8.0 broke. The names now cross as
the flag that keeps the meaning they have on the host, the spelling Nix mode's
inner argv uses (``legacy_scanner_spelling``): ``--only-scanners`` when the host's
``default_scanners`` names no scanner, where the list is the whole selection, and
``--add-scanners`` when it names some, which the list then adds to. Beside
``only_scanners`` or ``add_scanners`` the list is refused before a container runs,
in the words ``run_ash_scan`` uses for each pair: the pair with ``add_scanners``
here, the one with ``only_scanners`` in
tests/unit/interactions/test_run_ash_scan_handoff_refusals.py, which also holds the
runner command builder's own refusal of the list (it is handed the translated flags
only).

No test here builds an image or starts a container or a process. The run skips the
image build, the runner lookup, the repository lookup and the host ids are
stand-ins, runner commands are refused, and the container run is a recorder that
returns the usage-error exit an older image gives.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import pytest

from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.utils import get_scan_set, subprocess_utils
from automated_security_helper.utils.subprocess_utils import create_completed_process

pytestmark = pytest.mark.unit

#: run_ash_scan's refusal of the deprecated scanners list beside add_scanners.
LEGACY_BESIDE_ADD = (
    "scanners cannot be combined with add_scanners: scanners is deprecated and "
    "states the whole selection outside precommit mode. Use only_scanners for the "
    "whole selection, or move every name to add_scanners."
)

#: Variables that feed a scan's selection, its config or the container runner.
CLEARED_VARIABLES = (
    "ASH_CONFIG",
    "ASH_SCANNERS",
    "ASH_ONLY_SCANNERS",
    "ASH_ADD_SCANNERS",
    "ASH_EXCLUDE_SCANNERS",
    "ASH_EXCLUDED_SCANNERS",
    "ASH_IMAGE_NAME",
    "OCI_RUNNER",
    "OCI_RUNNER_WRAPPER",
    "CI",
    "IsCI",
    "ISCI",
    "CODEBUILD_BUILD_ID",
)


@pytest.fixture
def container(monkeypatch, tmp_path) -> Dict[str, List[List[str]]]:
    """run_ash_container with every step that would reach the host replaced.

    Returns the container commands the run asked for. Each is recorded and answered
    with exit 2 and a usage line, as an older image answers; no runner command and
    no git lookup is made.
    """
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    for name in CLEARED_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    seen: Dict[str, List[List[str]]] = {"runs": []}

    def refuse(cmd_list, *args: Any, **kwargs: Any):
        raise AssertionError(f"a real runner command was attempted: {cmd_list}")

    def fake_execute(cmd, debug=False, env=None):
        seen["runs"].append(list(cmd))
        return create_completed_process(
            args=list(cmd), returncode=2, stderr="Usage: ash ...\n"
        )

    monkeypatch.setattr(rac, "run_cmd_direct", refuse)
    monkeypatch.setattr(rac, "_execute_container", fake_execute)
    monkeypatch.setattr(
        rac, "_find_runner", lambda _name: str(tmp_path / "no-runtime" / "docker")
    )
    monkeypatch.setattr(subprocess_utils, "get_host_uid", lambda: 1000)
    monkeypatch.setattr(subprocess_utils, "get_host_gid", lambda: 1000)
    monkeypatch.setattr(
        get_scan_set, "git_repository_root", lambda path, *args, **kwargs: None
    )
    return seen


def _operator_config(tmp_path: Path, body: str) -> str:
    """An operator config file outside the scanned tree, by path."""
    path = tmp_path / "operator" / "ash.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"project_name: stub-selection\n{body}", encoding="utf-8")
    return str(path)


def _run(tmp_path: Path, **arguments: Any) -> Any:
    """run_ash_container over an empty source, with no image build."""
    source = tmp_path / "src"
    output = tmp_path / "out"
    source.mkdir(exist_ok=True)
    output.mkdir(exist_ok=True)
    return rac.run_ash_container(
        source_dir=str(source),
        output_dir=str(output),
        build=False,
        quiet=True,
        progress=False,
        color=False,
        **arguments,
    )


def _inner_argv(container: Dict[str, List[List[str]]]) -> List[str]:
    """The inner ``ash`` command line of the one container the run asked for."""
    assert len(container["runs"]) == 1, container["runs"]
    run = container["runs"][0]
    return run[run.index("ash") + 1 :]


class TestTheDeprecatedListCrossesAsTheFlagItMeans:
    def test_with_no_default_scanners_it_crosses_as_only_scanners(
        self, tmp_path, container
    ):
        """With no ``default_scanners``, the names are the whole selection and
        cross as ``--only-scanners``."""
        from tests.utils.stub_scanner_registry import values

        _run(tmp_path, scanners=["stub-beta"])
        inner = _inner_argv(container)

        assert values(inner, "--only-scanners") == ["stub-beta"]
        assert values(inner, "--add-scanners") == []
        assert "--scanners" not in inner

    def test_with_default_scanners_naming_scanners_it_crosses_as_add_scanners(
        self, tmp_path, container
    ):
        """With a host ``default_scanners`` that names scanners, the names add to
        them and cross as ``--add-scanners``."""
        from tests.utils.stub_scanner_registry import values

        config = _operator_config(tmp_path, "default_scanners:\n  only: [stub-alpha]\n")
        _run(tmp_path, scanners=["stub-beta"], config=config)
        inner = _inner_argv(container)

        assert values(inner, "--add-scanners") == ["stub-beta"]
        assert values(inner, "--only-scanners") == []
        assert "--scanners" not in inner

    def test_control_the_new_lists_cross_as_given(self, tmp_path, container):
        """Control: with no deprecated list, ``only_scanners`` crosses unchanged."""
        from tests.utils.stub_scanner_registry import values

        _run(tmp_path, only_scanners=["stub-beta"])
        inner = _inner_argv(container)

        assert values(inner, "--only-scanners") == ["stub-beta"]
        assert "--scanners" not in inner


class TestTheDeprecatedListBesideAnAdditionIsRefused:
    def test_the_list_beside_add_scanners_is_refused_before_a_container_runs(
        self, tmp_path, container
    ):
        """``scanners`` beside ``add_scanners`` is refused with a plain ValueError in
        run_ash_scan's words for the pair, and no container is asked for."""
        with pytest.raises(ValueError) as raised:
            _run(tmp_path, scanners=["stub-alpha"], add_scanners=["stub-beta"])

        assert type(raised.value) is ValueError, repr(raised.value)
        assert str(raised.value) == LEGACY_BESIDE_ADD
        assert container["runs"] == []
