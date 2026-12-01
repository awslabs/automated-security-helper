# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every terminal status an MCP scan can end in, decided by the runner.

WHY THIS EXISTS
---------------
``fail_on_incomplete_scanners`` defaults on, so a scan in which a selected scanner
was MISSING or ERROR exits 1. A crash also exits 1. ``_run_scan_async`` used to
close every exit 1 as ``failed`` with "ASH exited with code 1", so an MCP client
could not tell "the scan ran, here are partial results" from "the scan broke".
``incomplete`` is the status for the first.

The runner tells them apart by a structured signal, ``ScanIncompleteExit``.
``run_ash_scan`` raises it only where ``_compute_exit_code`` returned 1 with
results in hand, and it carries the ``ScanIncompleteness`` that verdict was
reached from. Neither the exit code nor the results file can carry that
signal. The crash case below is the reason: a run that dies after the SCAN phase
also exits 1, and the file it leaves behind names MISSING scanners just as a
finished incomplete scan's does.

HOW IT IS DRIVEN
----------------
The real ``run_ash_scan`` runs, with only ``_run_local_mode`` replaced. The
replacement writes the results file the way the real one does and returns a real
``AshAggregatedResults``, so ``_compute_exit_code``, the exception, the runner,
the registry, ``check_scan_progress`` and ``get_scan_results`` are all the
production code. The tests import nothing this change added at module level, so
on a tree without it they fail on the status they assert, not on an import.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple
from unittest.mock import patch

import pytest

from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.resource_management.scan_registry import (
    ScanRegistry,
)
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)

pytestmark = pytest.mark.unit

#: Scanners the roster declares, so the set-level arm reads these results the way
#: it reads a real run of the built-in scanners.
ROSTER = ["bandit", "detect-secrets", "grype", "semgrep", "syft"]


class _QuietLogger:
    """Stands in for ``_setup_logger``'s logger, which configures global handlers."""

    def __getattr__(self, name: str) -> Callable[..., None]:
        return lambda *args, **kwargs: None


def _model(statuses: Dict[str, ScannerStatus]) -> AshAggregatedResults:
    model = AshAggregatedResults()
    model.scanner_results = {
        name: ScannerTargetStatusInfo(status=status)
        for name, status in statuses.items()
    }
    model.metadata.expected_scanners = list(ROSTER)
    return model


PASSING = {
    "bandit": ScannerStatus.PASSED,
    "detect-secrets": ScannerStatus.FAILED,  # ran and found something
    "grype": ScannerStatus.PASSED,
    "semgrep": ScannerStatus.PASSED,
    "syft": ScannerStatus.PASSED,
}


def _scan(
    tmp_path: Path, local_mode: Callable[[Path], Tuple[Any, Any]]
) -> Tuple[ScanRegistry, str, Path]:
    """Run one MCP scan through the real runner and the real ``run_ash_scan``.

    *local_mode* receives the output directory and plays ``_run_local_mode``.
    """
    from automated_security_helper.cli import mcp_tools
    from automated_security_helper.interactions import run_ash_scan as ras

    source = tmp_path / "proj"
    source.mkdir()
    output = source / ".ash" / "ash_output"
    output.mkdir(parents=True)
    registry = ScanRegistry()
    scan_id = registry.register_scan(
        directory_path=str(source), output_directory=str(output)
    )

    with (
        patch.object(ras, "_setup_logger", lambda opts: _QuietLogger()),
        patch.object(
            ras, "_run_local_mode", lambda opts, logger: local_mode(opts.output_dir)
        ),
        patch.object(mcp_tools, "get_scan_registry", return_value=registry),
    ):
        asyncio.run(
            mcp_tools._run_scan_async(
                scan_id=scan_id,
                directory_path=str(source),
                output_dir=str(output),
                severity_threshold="MEDIUM",
            )
        )
    return registry, scan_id, output


def _finishes_with(
    statuses: Optional[Dict[str, ScannerStatus]],
) -> Callable[[Path], Tuple[Any, Any]]:
    """A ``_run_local_mode`` that writes and returns results, as the real one does."""

    def run(output_dir: Path) -> Tuple[Any, Any]:
        model = _model(statuses or {})
        model.save_model(output_dir)
        return model, None

    return run


def _incomplete_rows(payload: Dict[str, Any]) -> list:
    return sorted(
        (row["scanner"], row["status"], row["reason"])
        for row in payload["incomplete_scanners"]
    )


class TestTheRunnerDecidesEachTerminalStatus:
    def test_exit_zero_is_completed(self, tmp_path):
        registry, scan_id, _ = _scan(tmp_path, _finishes_with(PASSING))

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "completed"
        assert progress["is_complete"] is True
        assert progress["coverage_complete"] is True
        assert progress["incomplete_scanners"] == []

    def test_missing_scanners_are_incomplete_not_failed(self, tmp_path):
        statuses = dict(
            PASSING, grype=ScannerStatus.MISSING, syft=ScannerStatus.MISSING
        )
        registry, scan_id, _ = _scan(tmp_path, _finishes_with(statuses))

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "incomplete", progress.get("error_message")
        # Terminal: every documented poll loop stops on is_complete.
        assert progress["is_complete"] is True
        assert progress["coverage_complete"] is False
        assert progress["error_message"] is None
        assert _incomplete_rows(progress) == [
            ("grype", "MISSING", "missing_dependencies"),
            ("syft", "MISSING", "missing_dependencies"),
        ]

    def test_an_errored_scanner_is_incomplete_not_failed(self, tmp_path):
        statuses = dict(PASSING, semgrep=ScannerStatus.ERROR)
        registry, scan_id, _ = _scan(tmp_path, _finishes_with(statuses))

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "incomplete", progress.get("error_message")
        assert progress["is_complete"] is True
        assert progress["coverage_complete"] is False
        assert _incomplete_rows(progress) == [("semgrep", "ERROR", "error")]

    def test_a_crash_after_the_scan_phase_is_failed_despite_its_results_file(
        self, tmp_path
    ):
        """The case that rules out deciding from the results file.

        The SCAN phase has written a parseable file naming MISSING scanners, and
        then the run dies -- the real ``_run_local_mode`` turns any exception into
        ``sys.exit(1)``. A runner that read "exit 1 and the file shows a coverage
        gap" as incomplete would report this crash as a finished scan.
        """

        def crash(output_dir: Path) -> Tuple[Any, Any]:
            _model(dict(PASSING, grype=ScannerStatus.MISSING)).save_model(output_dir)
            raise SystemExit(1)

        registry, scan_id, _ = _scan(tmp_path, crash)

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "failed"
        assert progress["error_message"] == "ASH exited with code 1"
        assert progress["coverage_complete"] is None

    def test_a_raised_exception_is_failed(self, tmp_path):
        def explode(output_dir: Path) -> Tuple[Any, Any]:
            raise RuntimeError("scanner process went away")

        registry, scan_id, _ = _scan(tmp_path, explode)

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "failed"
        assert "scanner process went away" in progress["error_message"]
        assert progress["coverage_complete"] is None

    def test_an_unparseable_results_file_is_failed(self, tmp_path):
        """No results model, so ``_compute_exit_code`` exits 1 from its None arm."""

        def garbage(output_dir: Path) -> Tuple[Any, Any]:
            (output_dir / "ash_aggregated_results.json").write_text("{ not json")
            return None, None

        registry, scan_id, _ = _scan(tmp_path, garbage)

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "failed"
        assert progress["error_message"] == "ASH exited with code 1"
        assert progress["coverage_complete"] is None

    def test_a_cancel_during_the_run_stays_cancelled(self, tmp_path):
        """The runner finishing later does not overwrite the cancel, even as incomplete."""
        holder: Dict[str, Any] = {}

        def cancelled_mid_run(output_dir: Path) -> Tuple[Any, Any]:
            assert holder["registry"].cancel_scan(holder["scan_id"])
            return _finishes_with(dict(PASSING, grype=ScannerStatus.MISSING))(
                output_dir
            )

        from automated_security_helper.cli import mcp_tools

        original = mcp_tools.get_scan_registry

        def capture(local_mode):
            def run(output_dir: Path):
                registry = mcp_tools.get_scan_registry()
                holder["registry"] = registry
                holder["scan_id"] = next(
                    entry["scan_id"] for entry in registry.list_scans()
                )
                return local_mode(output_dir)

            return run

        registry, scan_id, _ = _scan(tmp_path, capture(cancelled_mid_run))
        assert mcp_tools.get_scan_registry is original

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "cancelled"


class TestAScanThatRanNoScannerIsNeverCompleted:
    """#640's purpose, held at the MCP surface: nothing measured is not clean."""

    def test_every_scanner_skipped_is_incomplete(self, tmp_path):
        statuses = dict.fromkeys(ROSTER, ScannerStatus.SKIPPED)
        registry, scan_id, _ = _scan(tmp_path, _finishes_with(statuses))

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "incomplete"
        assert progress["no_scanner_ran"] is True
        assert progress["coverage_complete"] is False

    def test_no_scanner_recorded_against_a_roster_is_incomplete(self, tmp_path):
        registry, scan_id, _ = _scan(tmp_path, _finishes_with({}))

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "incomplete"
        assert progress["no_scanner_ran"] is True


class TestPartialResultsStayReadable:
    def test_get_scan_results_returns_the_findings_and_names_the_gap(self, tmp_path):
        from automated_security_helper.core.resource_management.scan_tracking import (
            get_scan_results,
        )

        statuses = dict(PASSING, grype=ScannerStatus.MISSING)
        registry, scan_id, output = _scan(tmp_path, _finishes_with(statuses))
        assert registry.check_scan_progress(scan_id)["status"] == "incomplete"

        results = get_scan_results(output)

        assert results["success"] is True
        assert results["status"] == "incomplete"
        assert results["is_complete"] is True
        assert results["coverage_complete"] is False
        assert _incomplete_rows(results) == [
            ("grype", "MISSING", "missing_dependencies")
        ]
        # The partial results themselves: every scanner that ran is there.
        assert set(results["raw_results"]["scanner_results"]) == set(ROSTER)

    def test_a_completed_scan_reads_completed_from_the_results_tool(self, tmp_path):
        from automated_security_helper.core.resource_management.scan_tracking import (
            get_scan_results,
        )

        _, _, output = _scan(tmp_path, _finishes_with(PASSING))

        results = get_scan_results(output)

        assert results["status"] == "completed"
        assert results["coverage_complete"] is True


#: A plugin module a config the operator did not write named and ASH dropped, and
#: why, as the scan phase records the pair in ``metadata.dropped_plugin_modules``.
DROPPED_MODULE = "zz_off_host_plugins"
DROPPED_REASON = "its plugins send data off the host"
DROPPED_ROW = [{"module": DROPPED_MODULE, "reason": DROPPED_REASON}]


def _finishes_having_dropped_a_plugin_module(
    *, gate_off: bool = False
) -> Callable[[Path], Tuple[Any, Any]]:
    """A ``_run_local_mode`` whose results record a dropped plugin module, with every
    scanner of the roster PASSED, so the drop is the only gap."""

    def run(output_dir: Path) -> Tuple[Any, Any]:
        from automated_security_helper.config.ash_config import AshConfig

        model = _model(PASSING)
        model.metadata.dropped_plugin_modules = {DROPPED_MODULE: DROPPED_REASON}
        if gate_off:
            model.ash_config = AshConfig(fail_on_incomplete_scanners=False)
        model.save_model(output_dir)
        return model, None

    return run


class TestADroppedPluginModuleIsAGap:
    """A scan whose config named a plugin module ASH dropped reads incomplete, with
    the module named, instead of completed.

    Every scanner here PASSED and the roster is whole, so the drop is the only thing
    the status can be read from. The controls are the same scan with no drop, and
    with the gate off, which accepts the gap and still names it.
    """

    def test_the_status_is_incomplete_and_the_progress_names_the_module(self, tmp_path):
        registry, scan_id, _ = _scan(
            tmp_path, _finishes_having_dropped_a_plugin_module()
        )

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "incomplete", progress.get("error_message")
        assert progress["is_complete"] is True
        assert progress["coverage_complete"] is False
        assert progress["error_message"] is None
        assert progress["dropped_plugin_modules"] == DROPPED_ROW
        assert _incomplete_rows(progress) == [], "no scanner is the gap"

    def test_the_results_tool_returns_the_findings_and_names_the_module(self, tmp_path):
        from automated_security_helper.core.resource_management.scan_tracking import (
            get_scan_results,
        )

        registry, scan_id, output = _scan(
            tmp_path, _finishes_having_dropped_a_plugin_module()
        )
        assert registry.check_scan_progress(scan_id)["status"] == "incomplete"

        results = get_scan_results(output)

        assert results["status"] == "incomplete"
        assert results["coverage_complete"] is False
        assert results["dropped_plugin_modules"] == DROPPED_ROW
        assert set(results["raw_results"]["scanner_results"]) == set(ROSTER)

    def test_the_gate_off_is_completed_and_still_names_the_module(self, tmp_path):
        registry, scan_id, _ = _scan(
            tmp_path, _finishes_having_dropped_a_plugin_module(gate_off=True)
        )

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "completed"
        assert progress["coverage_complete"] is False
        assert progress["dropped_plugin_modules"] == DROPPED_ROW

    def test_a_scan_that_dropped_nothing_adds_no_key_to_its_progress(self, tmp_path):
        """Control, green at the base: the key is there only when a module was
        dropped, so a client of the existing payload sees no new key."""
        registry, scan_id, _ = _scan(tmp_path, _finishes_with(PASSING))

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "completed"
        assert progress["coverage_complete"] is True
        assert "dropped_plugin_modules" not in progress


class TestTheGateOffStillReportsTheGap:
    def test_gate_off_is_completed_with_coverage_complete_false(self, tmp_path):
        """An operator who turned the gate off has accepted the gap, not hidden it."""

        def gate_off(output_dir: Path) -> Tuple[Any, Any]:
            from automated_security_helper.config.ash_config import AshConfig

            model = _model(dict(PASSING, grype=ScannerStatus.MISSING))
            # The config the scan ran under, which is where the gate is read from
            # when no command-line flag was passed -- and the MCP runner passes none.
            model.ash_config = AshConfig(fail_on_incomplete_scanners=False)
            model.save_model(output_dir)
            return model, None

        registry, scan_id, _ = _scan(tmp_path, gate_off)

        progress = registry.check_scan_progress(scan_id)

        assert progress["status"] == "completed"
        assert progress["coverage_complete"] is False
        assert _incomplete_rows(progress) == [
            ("grype", "MISSING", "missing_dependencies")
        ]


class TestTheRegistryRefusesAnUnexplainedIncomplete:
    def test_finish_scan_needs_the_gap(self, tmp_path):
        from automated_security_helper.core.resource_management.scan_registry import (
            MCScanStatus,
        )

        registry = ScanRegistry()
        scan_id = registry.register_scan(
            directory_path=str(tmp_path), output_directory=str(tmp_path)
        )
        with pytest.raises(ValueError):
            registry.finish_scan(scan_id, MCScanStatus.INCOMPLETE)
        with pytest.raises(ValueError):
            registry.update_scan_status(scan_id, MCScanStatus.INCOMPLETE)
        assert registry.get_scan(scan_id).is_active()


class TestTheExitCodeAndTheStatusShareOneVerdict:
    """``_compute_exit_code`` exits 1 with results exactly when the runner says incomplete."""

    @pytest.mark.parametrize(
        "statuses",
        [
            PASSING,
            dict(PASSING, grype=ScannerStatus.MISSING),
            dict(PASSING, semgrep=ScannerStatus.ERROR),
            dict.fromkeys(ROSTER, ScannerStatus.SKIPPED),
            {},
        ],
        ids=["passing", "missing", "error", "all-skipped", "empty"],
    )
    def test_one_object_decides_both(self, statuses):
        from automated_security_helper.interactions.run_ash_scan import (
            ScanOptions,
            _compute_exit_code,
            scan_incompleteness,
        )

        model = _model(statuses)
        opts = ScanOptions(
            source_dir=Path("."), output_dir=Path("."), fail_on_findings=False
        )

        exit_code = _compute_exit_code(model, opts)

        assert (exit_code == 1) == bool(scan_incompleteness(model, gate=True))


class TestWorkspaceProjectsFollowTheSameRule:
    def _close(self, tmp_path, remote: bool = False, **outcome_fields):
        from automated_security_helper.cli.mcp import workspace as ws
        from automated_security_helper.models.workspace import (
            ProjectRunStatus,
            WorkspaceProjectResult,
            WorkspaceResults,
        )

        registry = ScanRegistry()
        scan_id = registry.register_scan(
            directory_path=str(tmp_path), output_directory=str(tmp_path)
        )
        outcome = WorkspaceProjectResult(
            project="app",
            relative_path="app",
            display_label="app",
            status=ProjectRunStatus.COMPLETED,
            output_path=str(tmp_path),
            **outcome_fields,
        )
        payload = WorkspaceResults.model_construct(projects=[outcome])
        asked: Dict[str, Any] = {}

        def caller_is_remote(session_id):
            asked["session_id"] = session_id
            return remote

        # Red at the base: the store read the process-wide transport (stdio here,
        # so "not networked"), not the caller, and kept the pid for a remote
        # caller; the module no longer imports that reading, so it is not patched.
        with (
            patch.object(ws, "get_scan_registry", return_value=registry),
            patch.object(ws, "caller_is_remote", side_effect=caller_is_remote),
        ):
            ws._close_registrations(
                {"app": scan_id}, payload, session_id="the-calling-session"
            )
        if "could_not_stop" in (registry.get_scan(scan_id).coverage or {}):
            assert asked.get("session_id") == "the-calling-session", asked
        return registry.get_scan(scan_id)

    def test_for_a_remote_caller_the_stored_reason_names_no_pid(self, tmp_path):
        """Red at the base: the coverage kept on the registry entry, read back by
        any later progress call, decided whether to name the pid by the
        process-wide transport, while the response decided by the request-scoped
        ``caller_is_remote`` (which honours the operator's every-caller-remote
        override). On stdio under that override the response withheld the pid,
        the stored coverage kept it, and a later progress call returned it."""
        reason = "bandit's tool was still running after the stop (pid 7)"
        entry = self._close(
            tmp_path,
            remote=True,
            scanners={"bandit": "PASSED"},
            unstoppable_tools={"bandit": reason},
            scan_incomplete=True,
        )

        assert entry.status.value == "incomplete"
        assert entry.coverage["could_not_stop"] == [
            {
                "scanner": "bandit",
                "reason": "bandit's tool was still running after the stop",
            }
        ]

    def test_a_project_whose_gate_fired_is_incomplete(self, tmp_path):
        entry = self._close(
            tmp_path,
            scanners={"bandit": "PASSED", "grype": "MISSING"},
            incomplete_scanners=["grype"],
            scan_incomplete=True,
        )

        assert entry.status.value == "incomplete"
        assert [
            (row["scanner"], row["status"], row["reason"])
            for row in entry.coverage["incomplete_scanners"]
        ] == [("grype", "MISSING", "missing_dependencies")]

    def test_a_project_with_the_gate_off_is_completed_and_keeps_the_facts(
        self, tmp_path
    ):
        entry = self._close(
            tmp_path,
            scanners={"bandit": "PASSED", "grype": "MISSING"},
            incomplete_scanners=["grype"],
            scan_incomplete=False,
        )

        assert entry.status.value == "completed"
        assert entry.coverage["incomplete_scanners"][0]["scanner"] == "grype"

    def test_a_clean_project_is_completed(self, tmp_path):
        entry = self._close(tmp_path, scanners={"bandit": "PASSED"})

        assert entry.status.value == "completed"

    def test_a_project_failing_only_on_an_unevaluated_rule_names_it(self, tmp_path):
        """The arm no setting silences reaches the client in the single-scan shape.

        Every scanner ran and the gate is irrelevant; the project is incomplete
        on the rule alone, and the coverage says which rule, as a single scan's
        ``unevaluated_rules`` does. It used to say nothing: the projection
        hardcoded the list empty.
        """
        entry = self._close(
            tmp_path,
            scanners={"cdk-nag": "PASSED"},
            unevaluated_rules=["AwsSolutions-S1"],
            scan_incomplete=True,
        )

        assert entry.status.value == "incomplete"
        assert entry.coverage["incomplete_scanners"] == []
        assert entry.coverage["unevaluated_rules"] == ["AwsSolutions-S1"]
        assert entry.coverage["could_not_stop"] == []

    def test_a_project_failing_only_on_a_dropped_plugin_module_names_it(self, tmp_path):
        """Every scanner ran, so the only gap is the module the project's config
        named and ASH dropped; the coverage says which, in the single scan's shape,
        and the registry closes the project as incomplete on it."""
        entry = self._close(
            tmp_path,
            scanners={"bandit": "PASSED"},
            dropped_plugin_modules={DROPPED_MODULE: DROPPED_REASON},
            scan_incomplete=True,
        )

        assert entry.status.value == "incomplete"
        assert entry.coverage["incomplete_scanners"] == []
        assert entry.coverage["dropped_plugin_modules"] == DROPPED_ROW
        assert entry.coverage["could_not_stop"] == []

    def test_a_project_with_the_gate_off_keeps_the_dropped_module_in_its_facts(
        self, tmp_path
    ):
        entry = self._close(
            tmp_path,
            scanners={"bandit": "PASSED"},
            dropped_plugin_modules={DROPPED_MODULE: DROPPED_REASON},
            scan_incomplete=False,
        )

        assert entry.status.value == "completed"
        assert entry.coverage["dropped_plugin_modules"] == DROPPED_ROW

    def test_a_tool_ash_could_not_stop_is_named_in_the_single_scans_shape(
        self, tmp_path
    ):
        """A local caller (the default here) reads the stored reason as recorded,
        pid included, in the shape a single scan's progress gives it."""
        reason = "bandit's tool was still running after the stop (pid 7)"
        entry = self._close(
            tmp_path,
            scanners={"bandit": "PASSED"},
            unstoppable_tools={"bandit": reason},
            scan_incomplete=True,
        )

        assert entry.status.value == "incomplete"
        assert entry.coverage["could_not_stop"] == [
            {"scanner": "bandit", "reason": reason}
        ]
        assert entry.coverage["unevaluated_rules"] == []


def _coverage_keys() -> list[str]:
    """Every coverage key a results document carries, read from the code.

    ``result_filters._COVERAGE_KEYS`` is the one definition of them:
    ``coverage_complete`` and the gap keys, the list the summary and minimal views
    keep.
    """
    from automated_security_helper.core.resource_management.result_filters import (
        _COVERAGE_KEYS,
    )

    return list(_COVERAGE_KEYS)


async def _served_description(tool: str) -> str:
    """The description ``tools/list`` serves for *tool*.

    Read from the in-process registry and serialized as the transport does, the
    way test_mcp_wire_golden_in_process.py reads the surface it compares.
    """
    from automated_security_helper.cli.mcp_server import mcp

    for entry in await mcp.list_tools():
        wire = entry.model_dump(by_alias=True, mode="json", exclude_none=True)
        if wire.get("name") == tool:
            return wire.get("description") or ""
    raise AssertionError(f"the server lists no tool named {tool!r}")


def _names(description: str, key: str) -> bool:
    """Whether *description* names *key*: in backticks, or as the label of a
    ``- key:`` bullet, which is how get_scan_progress lists the keys it returns.

    A longer name that contains the key, or the key as a bare word in a
    sentence, does not name it.
    """
    in_backticks = f"`{key}`" in description
    as_bullet = re.search(rf"^\s*- {re.escape(key)}:", description, re.MULTILINE)
    return in_backticks or as_bullet is not None


def _unnamed(description: str, keys: list[str]) -> list[str]:
    """The *keys* that *description* does not name, in the order given."""
    return [key for key in keys if not _names(description, key)]


class TestTheToolDescriptionsNameEveryCoverageKey:
    """get_scan_results and get_scan_progress return the same coverage keys, so
    each description has to name every one of them: a client that reads only the
    descriptions then learns every gap a response can report.

    The keys come from the code, never from a docstring. The control runs the
    same check on descriptions with one key left out, so the check is known to
    fail.
    """

    @pytest.mark.asyncio
    @pytest.mark.parametrize("tool", ["get_scan_results", "get_scan_progress"])
    async def test_the_description_names_every_coverage_key(self, tool):
        keys = _coverage_keys()
        description = await _served_description(tool)
        assert keys, "the code names no coverage keys"
        assert description, f"{tool} is served without a description"

        unnamed = _unnamed(description, keys)

        assert not unnamed, (
            f"{tool}'s description does not name {unnamed}, which its response "
            "carries. Name each one in backticks."
        )

    @pytest.mark.parametrize(
        "form",
        ["The response carries `{key}`.", "    - {key}: what it holds."],
        ids=["backticks", "bullet"],
    )
    def test_the_check_fails_for_a_description_with_one_key_removed(self, form):
        """Control: the check can fail.

        A description that names every key, in the form under test, passes. The
        same description with one key left out fails, and names that key alone.
        A longer name that contains a key, and the bare word, name nothing.
        """
        keys = _coverage_keys()
        assert keys

        def describing(names):
            return "\n".join(form.format(key=name) for name in names)

        assert _unnamed(describing(keys), keys) == []
        for removed in keys:
            others = [key for key in keys if key != removed]
            assert _unnamed(describing(others), keys) == [removed]
        first = keys[0]
        assert _unnamed(f"`{first}_x` and {first}", [first]) == [first]


def _bullet(description: str, key: str) -> str:
    """The text of the ``- key:`` bullet of *description*, on one line.

    The bullet runs from its label to the next bullet, or to the end of the
    description, with each run of whitespace read as one space. Empty when
    *description* has no such bullet.
    """
    found = re.search(
        rf"^[ \t]*- {re.escape(key)}:(?P<text>.*?)(?=^[ \t]*- |\Z)",
        description,
        re.MULTILINE | re.DOTALL,
    )
    return " ".join(found.group("text").split()) if found else ""


class TestTheDroppedModulesBulletSaysWhatARecordMeans:
    """get_scan_progress lists a ``dropped_plugin_modules`` record for a plugin module
    ASH dropped, or for the module that defines a plugin class ASH left out. The
    scan's own messages and the results schema say the plugins of a recorded module
    may not have run: ``run_ash_scan`` keeps a submodule of a package the operator
    names in the record although the package's own import can run its plugins. So the
    description may not say that they did not run.

    The bullet is read from the description the server serves, and only that bullet:
    other bullets say "did not run" of scanners and converters.
    """

    @pytest.mark.asyncio
    async def test_the_bullet_says_the_plugins_may_not_have_run(self):
        description = await _served_description("get_scan_progress")
        bullet = _bullet(description, "dropped_plugin_modules")

        # Control: the bullet was found, and it is this key's own.
        assert "`module`" in bullet and "`reason`" in bullet, (
            "get_scan_progress's description has no dropped_plugin_modules bullet "
            f"that names `module` and `reason`: {bullet!r}"
        )

        assert "may not have run" in bullet, (
            "the dropped_plugin_modules bullet does not say that the plugins of a "
            f"recorded module may not have run: {bullet!r}"
        )
        assert "did not run" not in bullet, (
            "the dropped_plugin_modules bullet says the plugins did not run, which "
            f"a record cannot show: {bullet!r}"
        )

    def test_the_check_fails_for_a_bullet_that_says_they_did_not_run(self):
        """Control: the reader returns the bullet as it read when it said the
        plugins did not run, and stops at the next bullet, so the two checks above
        are the ones that fail on it."""
        old = (
            "  - could_not_stop: Each scanner whose tool ASH could not stop.\n"
            "  - dropped_plugin_modules: Present only when ASH left plugins of a\n"
            "    plugin module out of the scan, one record each with `module` and\n"
            "    `reason`. Those plugins did not run.\n"
            "  - finished_scanners / total_scanners: How many scanners ended.\n"
        )

        bullet = _bullet(old, "dropped_plugin_modules")

        assert bullet == (
            "Present only when ASH left plugins of a plugin module out of the scan, "
            "one record each with `module` and `reason`. Those plugins did not run."
        )
        assert "did not run" in bullet and "may not have run" not in bullet
        assert _bullet(old, "no_such_key") == ""
