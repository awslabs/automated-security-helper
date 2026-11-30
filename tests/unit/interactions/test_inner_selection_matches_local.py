"""A hand-off's inner scan selects what a local run of the same flags selects.

Why this file exists
--------------------
Container mode, nix mode and workspace mode hand the selection to another scan:
the container's and nix's inner ``ash scan`` gets an argv, and each workspace
project gets the list the workspace settles. Each hand-off used to fold the flags
on its own: container mode folded ``--only-scanners`` and ``--add-scanners`` into
one ``--scanners`` list, so ``--mode container --add-scanners X`` ran X alone, and
the workspace settled the same allowlist. Now every hand-off forwards the lists as
given and the inner scan folds them, so the set it selects is the set a local run
of the same flags selects.

How the set is read: the inner argv's scanner flags are run through
``_run_local_mode`` over the same stub universe and the same config as the local
run (tests/utils/stub_scanner_registry.py), so the inner scan's fold is the tree's
own. The workspace's set is read from ``settled_scanner_selection`` (the settle a
workspace run and its dry run both use).

Also here: the deprecated ``--scanners`` crosses a hand-off as the set a local run
of it selects (``--only-scanners X`` when nothing below names scanners, otherwise
``--add-scanners X``), no inner argv carries a deprecated spelling, and the
selection marker carries the exclusions. The marker tests run the inner scan whole.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import pytest

from automated_security_helper.core.enums import AshExitCode, RunMode
from automated_security_helper.core.exceptions import ASHConfigValidationError
from automated_security_helper.interactions import run_ash_container as rac
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.subprocess_utils import create_completed_process

pytestmark = pytest.mark.unit

#: The stub universe (tests/utils/stub_scanner_registry.py's UNIVERSE).
UNIVERSE = ("stub-alpha", "stub-beta", "stub-gamma")

#: A name no stub declares.
UNREGISTERED = "stub-delta"

MARKER = "--require-scanner-selection"

#: Option name -> the flag that carries it on the inner command line.
FLAGS = {
    "scanners": "--scanners",
    "only_scanners": "--only-scanners",
    "add_scanners": "--add-scanners",
    "exclude": "--exclude-scanners",
}

#: Host selections and the set a local run of them selects. add-unregistered
#: adds a name nothing registers beside one that resolves, which every run
#: accepts.
CASES = {
    "add": ({"add_scanners": ["stub-beta"]}, set(UNIVERSE)),
    "add-unregistered": (
        {"add_scanners": ["stub-beta", UNREGISTERED]},
        set(UNIVERSE),
    ),
    "add-and-exclude": (
        {"add_scanners": ["stub-beta"], "exclude": ["stub-beta"]},
        {"stub-alpha", "stub-gamma"},
    ),
    "only": ({"only_scanners": ["stub-beta"]}, {"stub-beta"}),
}

#: The cases a workspace dry run can take: its registry check refuses an
#: addition that names nothing registered (REFUSED_CASES).
DRY_RUN_CASES = {
    name: CASES[name] for name in ("add", "add-unregistered", "add-and-exclude", "only")
}

#: Host selections a local run refuses before it starts, and words of the
#: refusal: an addition that names no registered scanner, and one that names a
#: scanner ASH ships whose module the run did not load.
REFUSED_CASES = {
    "add-nothing-registered": (
        {"add_scanners": [UNREGISTERED]},
        f"None of the requested scanners exist: {UNREGISTERED}.",
    ),
    "add-unloaded-opt-in": (
        {"add_scanners": ["snyk-code"]},
        (
            "snyk-code is provided by "
            "automated_security_helper.plugin_modules.ash_snyk_plugins, "
            "which this run did not load."
        ),
    ),
}


def _argv_for(options: Dict[str, Any]) -> List[str]:
    argv: List[str] = []
    for name, flag in FLAGS.items():
        for value in options.get(name) or []:
            argv.extend([flag, value])
    return argv


def _inner_options(argv: List[str]) -> Dict[str, Any]:
    """The selection the inner argv gives, as options for a local run."""
    from tests.utils.stub_scanner_registry import values

    options: Dict[str, Any] = {}
    for name, flag in FLAGS.items():
        found = values(argv, flag)
        if found:
            options[name] = found
    markers = values(argv, MARKER)
    if markers:
        options["required_scanner_selection"] = markers[-1]
    return options


@pytest.fixture
def probe(monkeypatch, tmp_path):
    from tests.utils.stub_scanner_registry import SelectionProbe

    with SelectionProbe(monkeypatch, tmp_path, UNIVERSE) as installed:
        yield installed


# --------------------------------------------------------------------------- #
# Container mode: no runner, no image, no container (as
# tests/unit/interactions/test_container_older_image_usage_error.py does)
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def _no_real_runner(monkeypatch):
    def refuse(cmd_list, check=True, debug=False, shell=False, env=None):
        raise AssertionError(f"a real runner command was attempted: {cmd_list}")

    monkeypatch.setattr(rac, "run_cmd_direct", refuse)


@pytest.fixture
def container(monkeypatch, tmp_path) -> Dict[str, Any]:
    """The inner scan exits 2 and writes nothing; every command is recorded."""
    monkeypatch.chdir(tmp_path)
    seen: Dict[str, Any] = {"runs": []}
    monkeypatch.setattr(subprocess_utils, "get_host_uid", lambda: 1000)
    monkeypatch.setattr(subprocess_utils, "get_host_gid", lambda: 1000)
    monkeypatch.setattr(
        rac, "_find_runner", lambda _name: "/nonexistent/ash-test/docker"
    )

    def fake_execute(cmd, debug=False, env=None):
        seen["runs"].append(list(cmd))
        return create_completed_process(
            args=list(cmd), returncode=2, stderr="Usage: ash ...\n"
        )

    monkeypatch.setattr(rac, "_execute_container", fake_execute)
    for name in ("CI", "IsCI", "ISCI", "CODEBUILD_BUILD_ID", "ASH_IMAGE_NAME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    return seen


def _container_run(
    container: Dict[str, Any], probe: Any, args: List[str], config: Optional[str]
) -> List[str]:
    """The one container command a ``--mode container`` scan of *args* starts."""
    from tests.utils.stub_scanner_registry import invoke_scan

    result = invoke_scan(
        "fs",
        str(probe.source),
        "--output-dir",
        str(probe.tmp_path / "container-out"),
        "--mode",
        "container",
        "--no-build",
        "--no-progress",
        *(["--config", config] if config else []),
        *args,
    )
    assert len(container["runs"]) == 1, result.output
    return container["runs"][0]


def _inner_argv(run: List[str]) -> List[str]:
    """The inner ``ash`` command line inside the container command."""
    return run[run.index("ash") + 1 :]


def _nix_argv(probe: Any, config: Optional[str] = None, **options: Any) -> List[str]:
    from automated_security_helper.interactions.run_ash_scan import _nix_inner_argv

    return list(
        _nix_inner_argv(probe.options(mode=RunMode.nix, config=config, **options))
    )


# --------------------------------------------------------------------------- #
# Workspace mode
# --------------------------------------------------------------------------- #


def _workspace(root, config: Optional[str] = None):
    """Two projects, api and web, with no config of their own and no policy."""
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.workspace.resolver import resolve_workspace

    AshConfig.model_rebuild()
    for name in ("api", "web"):
        (root / name / "src").mkdir(parents=True, exist_ok=True)
        (root / name / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    path = root / "dev.code-workspace"
    path.write_text(
        json.dumps({"folders": [{"path": "api"}, {"path": "web"}]}), encoding="utf-8"
    )
    return resolve_workspace(path, default_config=config)


def _settled(root, plan, config: Optional[str] = None, **options: Any):
    """What the workspace settles for every project from the plan's settings."""
    from automated_security_helper.interactions.run_ash_scan import (
        ScanOptions,
        build_project_scan_settings,
    )
    from automated_security_helper.workspace.execution import (
        settled_scanner_selection,
    )
    from tests.utils.stub_scanner_registry import exclusion_field

    exclude = options.pop("exclude", None)
    if exclude is not None:
        options[exclusion_field()] = list(exclude)
    (root / "out").mkdir(exist_ok=True)
    settings = build_project_scan_settings(
        ScanOptions(
            source_dir=root,
            output_dir=root / "out",
            config=config,
            workspace_plan=plan,
            phases=[],
            **options,
        )
    )
    return settled_scanner_selection(plan, settings)


def _settled_set(settled) -> set:
    from tests.utils.stub_scanner_registry import effective_selection

    return effective_selection(
        UNIVERSE,
        list(settled.enabled_scanners or ()),
        list(settled.excluded_scanners or ()),
    )


# --------------------------------------------------------------------------- #
# The selected set crosses every hand-off unchanged
# --------------------------------------------------------------------------- #


class TestTheInnerScanSelectsWhatALocalRunSelects:
    @pytest.mark.parametrize("case", list(CASES))
    def test_container(self, probe, container, case):
        """For add, add-unregistered and add-and-exclude the inner set equals the
        local one; only is the control."""
        options, expected = CASES[case]
        run = _container_run(container, probe, _argv_for(options), None)

        inner = probe.local(**_inner_options(_inner_argv(run)))
        local = probe.local(**options)

        assert local == expected
        assert inner == local

    @pytest.mark.parametrize("case", list(CASES))
    def test_nix(self, probe, case):
        """For add, add-unregistered and add-and-exclude the inner set equals the
        local one; only is the control."""
        options, expected = CASES[case]
        argv = _nix_argv(probe, **dict(options))

        inner = probe.local(**_inner_options(argv))
        local = probe.local(**options)

        assert local == expected
        assert inner == local

    @pytest.mark.parametrize("case", list(CASES))
    def test_workspace(self, probe, case):
        """For add, add-unregistered and add-and-exclude the settled set equals
        the local one; only is the control."""
        options, expected = CASES[case]
        root = probe.tmp_path / "ws"
        root.mkdir()
        plan = _workspace(root)

        settled = _settled(root, plan, **dict(options))
        local = probe.local(**options)

        assert local == expected
        assert _settled_set(settled) == local

    @pytest.mark.parametrize("case", list(DRY_RUN_CASES))
    def test_workspace_dry_run(self, probe, monkeypatch, case):
        """For add, add-unregistered and add-and-exclude the dry run's settled set
        equals the local one; only is the control. The dry run's set is read from
        ``settled_scanner_selection`` as its pre-check calls it."""
        from automated_security_helper.models.workspace import WorkspaceExitCode
        from automated_security_helper.workspace import execution
        from tests.utils.stub_scanner_registry import clean_command_line, invoke_scan

        options, expected = DRY_RUN_CASES[case]
        root = probe.tmp_path / "ws"
        root.mkdir()
        _workspace(root)
        settle = execution.settled_scanner_selection
        settled: List[Any] = []

        def recorded_settle(*args, **kwargs):
            result = settle(*args, **kwargs)
            settled.append(result)
            return result

        monkeypatch.setattr(execution, "settled_scanner_selection", recorded_settle)
        clean_command_line(monkeypatch, root)
        result = invoke_scan(
            "workspace",
            "dev.code-workspace",
            "--output-dir",
            "out",
            "--dry-run",
            *_argv_for(options),
        )
        local = probe.local(**options)

        assert result.exit_code == int(WorkspaceExitCode.SUCCESS), result.output
        assert settled, "the dry run settled no selection"
        assert local == expected
        assert _settled_set(settled[-1]) == local


# --------------------------------------------------------------------------- #
# An addition a local run refuses is refused by every hand-off
# --------------------------------------------------------------------------- #


class TestTheInnerScanRefusesWhatALocalRunRefuses:
    """An addition a local run refuses is refused by every hand-off, in the
    same words: the container's and nix's inner scan, and the workspace's
    pre-check in its run and its dry run, before any project starts."""

    @staticmethod
    def _refused(probe, options: Dict[str, Any], expected: str) -> str:
        from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
        from tests.utils.stub_scanner_registry import refusal_text, words

        refusal = probe.local_refusal(**options)
        text = words(refusal_text(refusal))
        assert refusal.code == ASH_EXIT_USAGE_ERROR, text
        assert expected in text, text
        return text

    @pytest.mark.parametrize("case", list(REFUSED_CASES))
    def test_container(self, probe, container, case):
        options, expected = REFUSED_CASES[case]
        run = _container_run(container, probe, _argv_for(options), None)

        inner = self._refused(probe, _inner_options(_inner_argv(run)), expected)

        assert inner == self._refused(probe, options, expected)

    @pytest.mark.parametrize("case", list(REFUSED_CASES))
    def test_nix(self, probe, case):
        options, expected = REFUSED_CASES[case]
        argv = _nix_argv(probe, **dict(options))

        inner = self._refused(probe, _inner_options(argv), expected)

        assert inner == self._refused(probe, options, expected)

    @pytest.mark.parametrize("case", list(REFUSED_CASES))
    def test_workspace(self, probe, case):
        from automated_security_helper.core.exceptions import ScannerSelectionError
        from automated_security_helper.workspace.execution import (
            refuse_unresolvable_scanner_selection,
        )
        from tests.utils.stub_scanner_registry import words

        options, expected = REFUSED_CASES[case]
        root = probe.tmp_path / "ws"
        root.mkdir()
        plan = _workspace(root)
        settled = _settled(root, plan, **dict(options))

        with pytest.raises(ScannerSelectionError) as refused:
            refuse_unresolvable_scanner_selection(plan, settled)

        assert expected in words(str(refused.value))
        self._refused(probe, options, expected)

    @pytest.mark.parametrize("case", list(REFUSED_CASES))
    def test_workspace_dry_run(self, probe, monkeypatch, case):
        from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
        from tests.utils.stub_scanner_registry import (
            clean_command_line,
            invoke_scan,
            words,
        )

        options, expected = REFUSED_CASES[case]
        root = probe.tmp_path / "ws"
        root.mkdir()
        _workspace(root)
        clean_command_line(monkeypatch, root)
        result = invoke_scan(
            "workspace",
            "dev.code-workspace",
            "--output-dir",
            "out",
            "--dry-run",
            *_argv_for(options),
        )

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert expected in words(result.output), result.output
        self._refused(probe, options, expected)


# --------------------------------------------------------------------------- #
# The deprecated --scanners crosses as the set it selects
# --------------------------------------------------------------------------- #


class TestTheLegacyListCrossesAsTheSetItSelects:
    def test_container_with_nothing_below_crosses_as_only(self, probe, container):
        """With nothing below, it crosses as ``--only-scanners``."""
        from tests.utils.stub_scanner_registry import values

        inner = _inner_argv(
            _container_run(container, probe, ["--scanners", "stub-beta"], None)
        )

        assert values(inner, "--only-scanners") == ["stub-beta"]
        assert values(inner, "--add-scanners") == []
        assert values(inner, "--scanners") == []
        assert probe.local(**_inner_options(inner)) == {"stub-beta"}
        assert probe.local(scanners=["stub-beta"]) == {"stub-beta"}

    def test_container_with_a_lower_layer_crosses_as_add(self, probe, container):
        """With a lower layer that names scanners, it crosses as ``--add-scanners``
        beside the marker."""
        from tests.utils.stub_scanner_registry import values

        config = probe.config("default_scanners:\n  only: [stub-alpha]\n")
        inner = _inner_argv(
            _container_run(container, probe, ["--scanners", "stub-beta"], config)
        )

        assert values(inner, "--add-scanners") == ["stub-beta"]
        assert values(inner, "--only-scanners") == []
        assert values(inner, "--scanners") == []
        expected = {"stub-alpha", "stub-beta"}
        assert probe.local(config=config, **_inner_options(inner)) == expected
        assert probe.local(config=config, scanners=["stub-beta"]) == expected

    def test_nix_with_nothing_below_crosses_as_only(self, probe):
        """With nothing below, the nix argv spells it ``--only-scanners``."""
        from tests.utils.stub_scanner_registry import values

        argv = _nix_argv(probe, scanners=["stub-beta"])

        assert values(argv, "--only-scanners") == ["stub-beta"]
        assert values(argv, "--add-scanners") == []
        assert values(argv, "--scanners") == []
        assert probe.local(**_inner_options(argv)) == {"stub-beta"}

    def test_nix_with_a_lower_layer_crosses_as_add(self, probe):
        """With a lower layer that names scanners, the legacy list crosses as
        ``--add-scanners``."""
        from tests.utils.stub_scanner_registry import values

        config = probe.config("default_scanners:\n  only: [stub-alpha]\n")
        argv = _nix_argv(probe, config=config, scanners=["stub-beta"])

        assert values(argv, "--add-scanners") == ["stub-beta"]
        assert values(argv, "--only-scanners") == []
        assert values(argv, "--scanners") == []
        expected = {"stub-alpha", "stub-beta"}
        assert probe.local(config=config, **_inner_options(argv)) == expected
        assert probe.local(config=config, scanners=["stub-beta"]) == expected


# --------------------------------------------------------------------------- #
# No inner command line carries a deprecated spelling
# --------------------------------------------------------------------------- #


def _deprecated_spellings() -> List[str]:
    from automated_security_helper.cli.list_parameters import (
        DEPRECATED_OPTION_SPELLINGS,
    )

    rows = (
        DEPRECATED_OPTION_SPELLINGS.values()
        if isinstance(DEPRECATED_OPTION_SPELLINGS, dict)
        else DEPRECATED_OPTION_SPELLINGS
    )
    return [row.old for row in rows]


def _carried(argv: List[str], spelling: str) -> bool:
    return any(arg == spelling or arg.startswith(f"{spelling}=") for arg in argv)


class TestNoInnerArgvCarriesADeprecatedSpelling:
    @pytest.mark.parametrize(
        "args, lower_layer",
        [
            (["--scanners", "stub-beta"], False),
            (["--scanners", "stub-beta"], True),
            (["--add-scanners", "stub-beta"], False),
            (["--only-scanners", "stub-beta"], False),
        ],
        ids=["legacy", "legacy-lower-layer", "add", "only"],
    )
    def test_container(self, probe, container, args, lower_layer):
        """No container argv carries ``--scanners``, whatever the config names."""
        config = (
            probe.config("default_scanners:\n  only: [stub-alpha]\n")
            if lower_layer
            else None
        )
        run = _container_run(container, probe, args, config)

        assert "--scanners" not in run, run
        spellings = _deprecated_spellings()
        assert "--scanners" in spellings
        assert [s for s in spellings if _carried(run, s)] == [], run

    @pytest.mark.parametrize(
        "options",
        [
            {"scanners": ["stub-beta"]},
            {"add_scanners": ["stub-beta"]},
            {"only_scanners": ["stub-beta"]},
        ],
        ids=["legacy", "add", "only"],
    )
    def test_nix(self, probe, options):
        """No nix argv carries a deprecated spelling."""
        argv = _nix_argv(probe, **dict(options))

        assert "--scanners" not in argv, argv
        spellings = _deprecated_spellings()
        assert [s for s in spellings if _carried(argv, s)] == [], argv


# --------------------------------------------------------------------------- #
# The selection marker carries the exclusions
# --------------------------------------------------------------------------- #


class TestTheSelectionMarkerCarriesTheExclusions:
    def test_the_marker_names_only_add_and_exclude(self):
        """The marker holds ``only``, ``add`` and ``exclude``, each name stripped,
        lower-cased and kept once."""
        from automated_security_helper.core.scanner_selection import selection_marker

        marker = selection_marker([" Stub-Alpha "], [], ["STUB-BETA", "stub-beta"])

        assert list(json.loads(marker)) == ["add", "exclude", "only"]
        assert json.loads(marker) == {
            "add": [],
            "exclude": ["stub-beta"],
            "only": ["stub-alpha"],
        }

    def test_a_matching_marker_is_accepted(self):
        """A marker that matches the inner scan's lists is accepted."""
        from automated_security_helper.core.scanner_selection import (
            refuse_unmet_selection_marker,
            selection_marker,
        )

        marker = selection_marker(["stub-alpha"], [], ["stub-beta"])

        refuse_unmet_selection_marker(marker, ["stub-alpha"], [], ["stub-beta"])

    def test_a_different_exclusion_is_refused(self):
        """A different exclusion is refused."""
        from automated_security_helper.core.scanner_selection import (
            refuse_unmet_selection_marker,
            selection_marker,
        )

        marker = selection_marker(["stub-alpha"], [], ["stub-beta"])

        with pytest.raises(ASHConfigValidationError, match="differs from the one"):
            refuse_unmet_selection_marker(marker, ["stub-alpha"], [], ["stub-gamma"])

    def test_an_older_hosts_marker_reads_as_no_exclusions(self):
        """A host older than the exclusions writes only and add; the inner scan
        reads its exclusions as none."""
        from automated_security_helper.core.scanner_selection import (
            refuse_unmet_selection_marker,
        )

        older = json.dumps({"add": [], "only": ["stub-alpha"]}, sort_keys=True)

        refuse_unmet_selection_marker(older, ["stub-alpha"], [], [])
        with pytest.raises(ASHConfigValidationError, match="differs from the one"):
            refuse_unmet_selection_marker(older, ["stub-alpha"], [], ["stub-beta"])

    def test_the_container_marker_carries_the_hosts_exclusions(self, probe, container):
        """The container's marker carries the host's exclusions."""
        from tests.utils.stub_scanner_registry import values

        config = probe.config(
            "default_scanners:\n  only: [stub-alpha]\n  exclude: [stub-beta]\n"
        )
        run = _container_run(container, probe, [], config)

        assert json.loads(values(run, MARKER)[0]) == {
            "add": [],
            "exclude": ["stub-beta"],
            "only": ["stub-alpha"],
        }

    def test_the_inner_scan_runs_with_a_marker_that_matches(self, probe):
        """With a marker that matches, the inner scan runs."""
        config = probe.config(
            "default_scanners:\n  only: [stub-alpha]\n  exclude: [stub-beta]\n"
        )
        marker = json.dumps(
            {"add": [], "exclude": ["stub-beta"], "only": ["stub-alpha"]},
            sort_keys=True,
        )

        selected = probe.local(config=config, required_scanner_selection=marker)

        assert selected == {"stub-alpha"}

    def test_the_inner_scan_refuses_a_mismatch_before_any_scanner(self, probe):
        """A mismatch is refused as a config error before any scanner starts."""
        from tests.utils.stub_scanner_registry import refusal_text, words

        config = probe.config(
            "default_scanners:\n  only: [stub-alpha]\n  exclude: [stub-beta]\n"
        )
        marker = json.dumps(
            {"add": [], "exclude": ["stub-gamma"], "only": ["stub-alpha"]},
            sort_keys=True,
        )

        refusal = probe.local_refusal(config=config, required_scanner_selection=marker)

        assert refusal.code == AshExitCode.INVALID_CONFIG, refusal_text(refusal)
        assert "differs from the one the host read" in words(refusal_text(refusal))

    def test_control_the_inner_scan_accepts_an_older_hosts_marker(self, probe):
        """Control: an only/add marker matching a config with no exclusions runs
        the scan."""
        config = probe.config("default_scanners:\n  only: [stub-alpha]\n")
        older = json.dumps({"add": [], "only": ["stub-alpha"]}, sort_keys=True)

        selected = probe.local(config=config, required_scanner_selection=older)

        assert selected == {"stub-alpha"}
