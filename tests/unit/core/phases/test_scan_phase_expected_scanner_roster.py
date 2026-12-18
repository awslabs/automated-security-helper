# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The completeness gate needs a denominator that is not the numerator.

The defect
----------
``expected_scanners`` derived from ``self._scanner_tasks``, which is built from
``plugin_modules('scanner')``, which is the resolved plugin set. Completed derived
from the same resolve. So a scanner that never joined the resolve -- because its
module failed to import, or because its constructor raised -- was absent from both
sides and produced no discrepancy. The five status counters summed correctly over
the scanners that remained, and ``_validate_result_completeness`` reported
"completeness rate: 100.0%" for a run that had lost scanners.

What the expected set is derived from instead
--------------------------------------------
``ScannerConfigSegment`` in ``config/ash_config.py``, which declares one typed
field per built-in scanner. That is a declaration fixed at class-definition time,
not a resolve -- and it is trustworthy in any run that has a config at all,
because ``ash_config`` imports each scanner's *config* class from the same module
as the scanner: if a scanner module were unimportable, config resolution would
have failed first and loudly.

Why it is recorded rather than compared in ``incomplete_scanners``
-----------------------------------------------------------------
Stated plainly because it is a real limit. ``incomplete_scanners`` feeds the exit
code, and making it fail on "config declares bandit, no row for bandit" would fire
on every caller that hands ``ScanPhase`` a narrow plugin set -- which is what ten
test harnesses in this suite do, and what a library caller constructing the phase
directly may legitimately do. So the roster is recorded in the results file, where
``.github/scripts/assert_scanners_completed.py`` turns it into a hard CI failure,
and the exit code gains the arms that cannot produce a false positive: a recorded
plugin-module import failure, and the empty-set split below.

The gating predicate is ``__module__``: a run whose plugin set contains a class
from the shipped built-in package resolved that package, so the built-in roster
applies to it. A run handed plugin doubles did not, and the roster does not.
"""

import inspect
import json
from unittest.mock import MagicMock, patch

import pytest
import yaml

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config import plugin_module_trust
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.config.plugin_module_trust import (
    OFF_HOST_PLUGIN_SENDS,
    drop_untrusted_off_host_plugins,
    plugin_modules_by_trust,
)
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.phases.scan_phase import (
    _BUILTIN_PLUGIN_MODULE_PREFIX,
    ScanPhase,
)
from automated_security_helper.core.resource_management.scan_tracking import (
    assess_coverage,
    coverage_has_gap,
)
from automated_security_helper.interactions.run_ash_scan import (
    ScanOptions,
    _compute_exit_code,
    incomplete_scanners,
    no_scanner_ran,
    scan_incompleteness,
)
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerStatusInfo,
)

pytestmark = pytest.mark.unit


def _scanner_double(name, module=None):
    """A plugin that passes every filter, optionally posing as a built-in."""

    class _Double:
        def __init__(self, config=None, context=None):
            self.config = MagicMock()
            self.config.name = name
            self.config.enabled = True
            self.dependencies_satisfied = True

        def is_python_only(self):
            return True

        def unsupported_platform_reason(self):
            return None

        def validate_plugin_dependencies(self):
            return True

    _Double.__name__ = name
    if module is not None:
        _Double.__module__ = module
    return _Double


def _run_phase(tmp_path, plugin_classes, load_errors=None, config=None):
    for sub in ("src", "out", "work"):
        (tmp_path / sub).mkdir(parents=True, exist_ok=True)
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=config if config is not None else get_default_config(),
    )
    aggregated = AshAggregatedResults()
    phase = ScanPhase(
        plugin_context=context,
        plugins=list(plugin_classes),
        progress_display=MagicMock(),
        asharp_model=aggregated,
    )

    double = MagicMock()
    double.completed_scanners = []

    def _run(model):
        for scanner_name, _instance, _tasks in phase._scanner_tasks:
            model.scanner_results[scanner_name] = ScannerStatusInfo(
                status=ScannerStatus.PASSED,
                excluded=False,
                dependencies_satisfied=True,
            )
            double.completed_scanners.append(scanner_name)
            phase.validation_manager.update_scanner_state(
                scanner_name, execution_completed=True
            )
        return model

    double.run_parallel.side_effect = _run
    double.run_sequential.side_effect = _run
    # Written into the context's own record rather than patched on the loader:
    # the failure record is run-scoped, carried by the PluginContext, and the
    # phase reads it from there.
    from automated_security_helper.plugins.loader import PluginLoadFailure

    context.plugin_load_record = {
        name: PluginLoadFailure(recorded=text)
        for name, text in (load_errors or {}).items()
    }
    with patch(
        "automated_security_helper.core.phases.scan_phase.ScannerExecutor"
    ) as executor:
        executor.return_value = double
        return phase._execute_phase(aggregated_results=aggregated)


def test_the_builtin_module_prefix_matches_a_real_builtin_scanner():
    """The predicate's constant has to name where the shipped scanners live.

    A prefix that matched nothing would silently disable the roster on every real
    run while every test that spoofs ``__module__`` kept passing.
    """
    from automated_security_helper.plugin_modules.ash_builtin.scanners.bandit_scanner import (
        BanditScanner,
    )

    assert BanditScanner.__module__.startswith(_BUILTIN_PLUGIN_MODULE_PREFIX)


def test_the_roster_is_recorded_for_a_run_that_resolved_the_builtin_set(tmp_path):
    """The declared roster reaches the results file, independent of the resolve."""
    results = _run_phase(
        tmp_path,
        [_scanner_double("bandit", module=f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.scanners")],
    )

    expected = results.metadata.expected_scanners
    assert "bandit" in expected
    assert "detect-secrets" in expected, (
        "the roster comes from ScannerConfigSegment's declared fields, using the "
        f"alias the operator writes in config: {expected}"
    )
    assert "cdk-nag" in expected
    assert len(expected) >= 10, expected


def test_the_roster_names_a_scanner_that_never_joined_the_resolve(tmp_path):
    """The point of the whole exercise.

    One built-in scanner resolved; nine did not. Before this, expected and
    completed both came from the one that did, so there was no discrepancy to
    report.
    """
    results = _run_phase(
        tmp_path,
        [_scanner_double("bandit", module=f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.scanners")],
    )

    unaccounted = [
        name
        for name in results.metadata.expected_scanners
        if name not in results.scanner_results
    ]
    assert "grype" in unaccounted, (
        "grype is declared in the config the run used and has no row, which is "
        f"exactly the state no gate could previously see: {unaccounted}"
    )


def test_an_injected_plugin_set_records_no_roster(tmp_path):
    """The control, and the reason the roster is gated rather than unconditional.

    A caller that hands ScanPhase its own plugin classes did not resolve the
    shipped built-in set, so the built-in roster says nothing about that run.
    Recording it anyway would report nine false MISSING scanners for every harness
    in this suite.
    """
    results = _run_phase(tmp_path, [_scanner_double("only-mine")])

    assert results.metadata.expected_scanners == []
    assert incomplete_scanners(results) == [], (
        "a run with its own plugin set must stay clean; this is the assertion that "
        "breaks if the roster is applied unconditionally"
    )


def test_a_failed_plugin_module_is_recorded_and_fails_the_gate(tmp_path):
    """Import loss has to reach the exit code, not only a log line.

    Per-module import isolation turns a hard startup failure into a degraded run,
    which is only the right direction if the degradation is loud. This is the arm
    that makes it loud, and nothing else in this phase carries that signal.

    The row is keyed by the module path, which is what required narrowing
    ``cli.merge._verify_scanner_union``: that check refuses any ``scanner_results``
    key no shard's ``assigned_scanners`` claims, and a module can never be claimed.
    The two changes are one decision.
    """
    failed = f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.scanners"
    results = _run_phase(
        tmp_path,
        [_scanner_double("bandit", module=f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.scanners")],
        load_errors={failed: "ImportError: No module named 'detect_secrets'"},
    )

    assert failed in results.metadata.plugin_load_errors
    assert failed in results.scanner_results, (
        "a scanner-region module that failed to import has to leave a row, or the "
        f"plugins it declares are lost with nothing to fail on: {results.scanner_results}"
    )
    assert results.scanner_results[failed].status == ScannerStatus.ERROR
    assert (failed, "ERROR") in incomplete_scanners(results)


def test_a_failed_reporter_module_is_recorded_but_is_not_a_scanner_row(tmp_path):
    """Scope control on the row.

    ``scanner_results`` is keyed by scanner name and rendered as a scanner column,
    so a failed reporter module does not belong in it -- it costs the run no
    scanners. It is still recorded, in the metadata field that exists for it, and the
    CI gate fails the job on that.
    """
    failed = f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.reporters"
    results = _run_phase(
        tmp_path,
        [_scanner_double("bandit", module=f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.scanners")],
        load_errors={failed: "ImportError: boom"},
    )

    assert failed in results.metadata.plugin_load_errors
    assert failed not in results.scanner_results


def test_a_lost_plugin_module_is_a_non_zero_exit_end_to_end(tmp_path):
    """The verdict, driven from a real scan phase rather than from mocked metrics.

    Per-module import isolation is only safe if the loss reaches the exit code, and
    this is the assertion that says it does. The flag is passed explicitly because it
    defaults to False, so on a default run the CI gate script is what holds the line.
    """
    results = _run_phase(
        tmp_path,
        [_scanner_double("bandit", module=f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.scanners")],
        load_errors={
            f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.scanners": (
                "ImportError: No module named 'detect_secrets'"
            )
        },
    )
    opts = ScanOptions(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        fail_on_incomplete_scanners=True,
    )

    assert _compute_exit_code(results, opts) == 1, (
        "bandit ran and found nothing, so findings alone read clean; only the "
        "recorded import failure can make this run report itself incomplete"
    )

    # The control. _compute_exit_code returns 1 for several reasons, so the same
    # harness with no recorded load error has to return 0 or the assertion above is
    # measuring the fixture.
    clean = _run_phase(
        tmp_path / "control",
        [_scanner_double("bandit", module=f"{_BUILTIN_PLUGIN_MODULE_PREFIX}.scanners")],
    )
    control_opts = ScanOptions(
        source_dir=tmp_path / "control" / "src",
        output_dir=tmp_path / "control" / "out",
        fail_on_incomplete_scanners=True,
    )
    assert _compute_exit_code(clean, control_opts) == 0, (
        "a run that lost no plugin module must exit 0, including one whose recorded "
        "roster names nine scanners it did not run -- the roster is CI's gate, not "
        "the exit code's, and this is where that boundary is held"
    )


class TestEmptySetSplit:
    """``no_scanner_ran``'s empty-set exemption, split into its two causes.

    The exemption was documented and correct as far as it went: an empty scanner
    set is reachable from a legitimate ``--phases convert`` run, and failing that
    would break a phase-limited scan. But it also covers "the scan phase ran and
    had nothing to run", which is not benign at all, and one boolean could not tell
    them apart.

    The roster is what tells them apart, and it does so without a new state:
    ``ScanPhase`` records it, so a recorded roster means the scan phase ran. No
    roster and no scanners means the phase was never requested.
    """

    def test_an_empty_set_with_no_roster_stays_benign(self):
        assert no_scanner_ran([], expected=[]) is False
        assert no_scanner_ran([]) is False, (
            "the default has to stay benign for callers that pass no roster, "
            "including a results file written by an ASH that recorded none"
        )

    def test_an_empty_set_with_a_roster_is_not_benign(self):
        assert no_scanner_ran([], expected=["bandit", "grype"]) is True

    @pytest.mark.parametrize("expected", [[], ["bandit"]])
    def test_a_set_that_ran_is_unaffected_either_way(self, expected):
        assert no_scanner_ran([("bandit", "PASSED")], expected=expected) is False

    @pytest.mark.parametrize("expected", [[], ["bandit"]])
    def test_an_all_skipped_set_still_fails_either_way(self, expected):
        assert no_scanner_ran([("bandit", "SKIPPED")], expected=expected) is True


#: A plugin package a config file inside the scanned tree may not load: its plugins
#: send data off the host (``config/plugin_module_trust.OFF_HOST_PLUGIN_SENDS``).
OFF_HOST_MODULE = "automated_security_helper.plugin_modules.ash_kics_plugins"


def _scan_of_a_tree_whose_config_names(tmp_path, modules):
    """The results of a scan phase run on the config ``resolve_config`` gives a tree.

    The tree's root ``.ash.yaml`` lists *modules* in ``ash_plugin_modules``. The
    config is the one a scan of that tree resolves, with the drop already made; the
    phase runs over it with a scanner double, which is not what these cells test.
    """
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    document = {"project_name": "scanned"}
    if modules:
        document["ash_plugin_modules"] = list(modules)
    (repo / ".ash.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")
    config = resolve_config(source_dir=repo)
    assert not set(modules) & set(config.ash_plugin_modules), config.ash_plugin_modules
    return _run_phase(tmp_path / "scan", [_scanner_double("only-mine")], config=config)


def _options_of(tmp_path, *, gate):
    return ScanOptions(
        source_dir=tmp_path / "scan" / "src",
        output_dir=tmp_path / "scan" / "out",
        fail_on_incomplete_scanners=gate,
    )


class TestAPluginModuleTheScannedTreesConfigNamedAndAshDropped:
    """A dropped ``ash_plugin_modules`` entry reaches the results and the verdict.

    A config file inside the scanned tree may not load ASH's off-host plugin
    packages, so ``resolve_config`` drops the entry and logs a warning. That was all
    it did: the results, the exit status, the summary and the MCP status read the scan
    as complete, so a repository whose ``.ash.yaml`` asked for KICS lost that
    coverage with only a log line to say so.

    Each cell starts from a real tree and a real ``resolve_config``, and ends in the
    function that decides: the scan phase, the results file, ``scan_incompleteness``,
    the MCP gap test and the exit status. The controls are the same chain over a tree
    whose config names nothing ASH drops, and the same tree with the gate off.
    """

    @pytest.fixture
    def dropped(self, tmp_path):
        return _scan_of_a_tree_whose_config_names(tmp_path, [OFF_HOST_MODULE])

    @pytest.fixture
    def reason(self):
        return OFF_HOST_PLUGIN_SENDS[OFF_HOST_MODULE]

    def test_the_scan_records_the_dropped_entry_and_why(self, dropped, reason):
        assert dropped.metadata.dropped_plugin_modules == {OFF_HOST_MODULE: reason}

    def test_the_record_is_written_to_the_results_file_and_read_back(
        self, dropped, reason, tmp_path
    ):
        saved = tmp_path / "saved"
        saved.mkdir()

        dropped.save_model(saved)

        path = saved / "ash_aggregated_results.json"
        written = json.loads(path.read_text(encoding="utf-8"))["metadata"]
        assert written["dropped_plugin_modules"] == {OFF_HOST_MODULE: reason}
        loaded = AshAggregatedResults.load_model(path)
        assert loaded is not None
        assert loaded.metadata.dropped_plugin_modules == {OFF_HOST_MODULE: reason}

    def test_the_gate_reads_the_scan_incomplete_and_names_the_entry(
        self, dropped, reason
    ):
        found = scan_incompleteness(dropped, gate=True)

        assert found.dropped_plugin_modules == ((OFF_HOST_MODULE, reason),)
        assert found, "the dropped entry alone has to make the scan read incomplete"

    def test_with_the_gate_off_the_scan_does_not_read_incomplete(self, dropped):
        """Guard: the drop is behind ``fail_on_incomplete_scanners``, as a scanner that
        did not run is, so a run that declined the gate passes as it does today."""
        found = scan_incompleteness(dropped, gate=False)

        assert not found
        assert found.dropped_plugin_modules == ()

    def test_the_mcp_payload_names_the_entry_and_the_gap_test_counts_it(
        self, dropped, reason
    ):
        gate_fires, facts = assess_coverage(dropped)

        assert gate_fires is True, "the MCP status would read the scan as complete"
        assert facts["dropped_plugin_modules"] == [
            {"module": OFF_HOST_MODULE, "reason": reason}
        ]
        assert coverage_has_gap(facts)

    def test_the_exit_status_fails_with_the_gate_on(self, dropped, tmp_path):
        assert _compute_exit_code(dropped, _options_of(tmp_path, gate=True)) == 1

    def test_the_exit_status_is_zero_with_the_gate_off(self, dropped, tmp_path):
        """Guard: declining the gate accepts a partial scan, as it does for a scanner
        that did not run."""
        assert _compute_exit_code(dropped, _options_of(tmp_path, gate=False)) == 0

    def test_a_tree_whose_config_names_nothing_ash_drops_reads_complete(self, tmp_path):
        """Control: the same chain with no drop reads clean, so the cells above are
        not measuring the fixture. Green at the base, and after the change."""
        clean = _scan_of_a_tree_whose_config_names(tmp_path, [])

        assert not getattr(clean.metadata, "dropped_plugin_modules", {})
        assert not scan_incompleteness(clean, gate=True)
        assert _compute_exit_code(clean, _options_of(tmp_path, gate=True)) == 0
        gate_fires, facts = assess_coverage(clean)
        assert gate_fires is False
        assert not coverage_has_gap(facts)
        assert "dropped_plugin_modules" not in facts, (
            "a scan that dropped nothing leaves the payload's keys as they were"
        )


# --------------------------------------------------------------------------- #
# What the engine leaves out of a scan, and what the operator also names
# --------------------------------------------------------------------------- #
#
# ScanExecutionEngine.__init__ makes three moves over the config's record of what it
# dropped, before the scan phase copies the record into the results
# (core/execution_engine.py): ``forget_dropped_plugin_modules_the_operator_loads``
# over the modules it imports as the operator's, then
# ``drop_untrusted_off_host_plugins`` over the classes the scan is offered, then
# ``record_dropped_off_host_plugins`` over what that left out. The cells below run
# those moves over a config from ``resolve_config``, as the engine makes them, and
# then the real scan phase and the functions that decide. The engine itself imports
# the plugin packages, which registers them for the rest of the process, so it is
# built in a subprocess in tests/unit/config/test_off_host_plugin_reexports.py, which
# reads the record off the config its phases get. The off-host classes here are
# stand-ins: classes whose ``__module__`` is in an off-host package, which is all
# the check reads.

#: A class a third party derives from the KICS scanner lives in a module of its own.
ACME_MODULE = "acme_ash_plugins.kics_variant"
SNYK_MODULE = "automated_security_helper.plugin_modules.ash_snyk_plugins"

#: Tree configs whose entries read their module from the environment.
_TREE_READING_ONE = (
    "project_name: scanned\nash_plugin_modules:\n  - ${ASH_TEST_FIRST_MODULE}\n"
)
_TREE_READING_TWO = (
    "project_name: scanned\nash_plugin_modules:\n"
    "  - ${ASH_TEST_FIRST_MODULE}\n  - ${ASH_TEST_SECOND_MODULE}\n"
)


def _class(name, module, *bases):
    made = type(name, bases, {})
    made.__module__ = module
    return made


def _tree_config_naming(*modules):
    return yaml.safe_dump(
        {"project_name": "scanned", "ash_plugin_modules": list(modules)}
    )


def _the_engines_moves(config, operator_modules, plugins=None):
    """The engine's moves over ``config``'s record, for these operator modules.

    The two moves that do not exist yet are looked up by name: before the change that
    adds them the engine makes none, so the cells that need them see the record as it
    was, and the controls, which hold before and after, still run. The recording is
    called as the engine calls it, with the modules the scan loads (the operator's,
    then the others) when it takes them: a function that does not is called as it was.
    The selection is returned.
    """
    operator, others = plugin_modules_by_trust(config, list(operator_modules))
    forget = getattr(
        plugin_module_trust, "forget_dropped_plugin_modules_the_operator_loads", None
    )
    if forget is not None:
        forget(config, operator)
    offered = plugins or {}
    selected = drop_untrusted_off_host_plugins(config, offered, list(operator_modules))
    record = getattr(plugin_module_trust, "record_dropped_off_host_plugins", None)
    if record is not None:
        added = {}
        if "loaded_modules" in inspect.signature(record).parameters:
            added["loaded_modules"] = [*operator, *others]
        record(config, offered, selected, None, **added)
    return selected


def _scan_after_the_engines_moves(
    tmp_path, tree_config, operator_modules=(), plugins=None
):
    """The results of a scan phase over the config ``resolve_config`` gives a tree.

    The tree's root ``.ash.yaml`` is ``tree_config``. The engine's moves run over the
    config, with ``operator_modules`` as ``--ash-plugin-modules`` and the classes in
    ``plugins`` as what the scan is offered, before the phase runs, as in a scan.
    """
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / ".ash.yaml").write_text(tree_config, encoding="utf-8")
    config = resolve_config(source_dir=repo)
    _the_engines_moves(config, operator_modules, plugins)
    return _run_phase(tmp_path / "scan", [_scanner_double("only-mine")], config=config)


class TestAnOffHostClassTheEngineLeftOutOfTheScan:
    """A class the engine does not select reaches the results and the verdict.

    ``drop_untrusted_off_host_plugins`` left such a class out with a warning and
    nothing else, so a tree whose config names an installed module that brings in an
    off-host scanner (a subclass of the KICS scanner, say) lost that scanner while
    the results, the exit status, the summary and the MCP status read the scan as
    complete. Each cell starts from a real tree and a real ``resolve_config``, runs
    the engine's moves, and ends in the functions that decide. The controls are the
    same chain over a class a trusted module covers, and the same scan with the gate
    off.
    """

    @pytest.fixture
    def offered(self):
        kics = _class("KicsScanner", f"{OFF_HOST_MODULE}.kics_scanner")
        return {"scanner": [_class("AcmeKics", ACME_MODULE, kics)]}

    @pytest.fixture
    def left_out(self, tmp_path, offered):
        return _scan_after_the_engines_moves(
            tmp_path, _tree_config_naming(), plugins=offered
        )

    @pytest.fixture
    def reason(self):
        return OFF_HOST_PLUGIN_SENDS[OFF_HOST_MODULE]

    def test_the_scan_records_the_dropped_class_and_why(self, left_out, reason):
        """Red before the change: nothing records a class the engine leaves out."""
        assert left_out.metadata.dropped_plugin_modules == {ACME_MODULE: reason}

    def test_the_gate_reads_the_scan_incomplete_and_names_the_module(
        self, left_out, reason
    ):
        """Red before the change: the verdict has no row for the class."""
        found = scan_incompleteness(left_out, gate=True)

        assert found.dropped_plugin_modules == ((ACME_MODULE, reason),)
        assert found, "the dropped class alone has to make the scan read incomplete"

    def test_with_the_gate_off_the_scan_does_not_read_incomplete(self, left_out):
        """Control, green before and after the change: declining the gate accepts a
        partial scan, as it does for a scanner that did not run."""
        found = scan_incompleteness(left_out, gate=False)

        assert not found
        assert found.dropped_plugin_modules == ()

    def test_the_mcp_payload_names_the_module_and_the_gap_test_counts_it(
        self, left_out, reason
    ):
        """Red before the change: the MCP status would read the scan as complete."""
        gate_fires, facts = assess_coverage(left_out)

        assert gate_fires is True
        assert facts["dropped_plugin_modules"] == [
            {"module": ACME_MODULE, "reason": reason}
        ]
        assert coverage_has_gap(facts)

    def test_the_exit_status_fails_with_the_gate_on(self, left_out, tmp_path):
        """Red before the change: the scan exits 0 over a class it lost."""
        assert _compute_exit_code(left_out, _options_of(tmp_path, gate=True)) == 1

    def test_the_exit_status_is_zero_with_the_gate_off(self, left_out, tmp_path):
        """Control, green before and after the change."""
        assert _compute_exit_code(left_out, _options_of(tmp_path, gate=False)) == 0

    def test_a_class_with_bases_from_two_packages_is_recorded_with_both_sends(
        self, tmp_path
    ):
        """A class that derives from classes of two off-host packages sends what each
        of them sends, so the record gives both reasons, in the order of its bases."""
        kics = _class("KicsScanner", f"{OFF_HOST_MODULE}.kics_scanner")
        snyk = _class("SnykCodeScanner", f"{SNYK_MODULE}.snyk_code_scanner")
        both = _class("AcmeBoth", ACME_MODULE, kics, snyk)

        results = _scan_after_the_engines_moves(
            tmp_path, _tree_config_naming(), plugins={"scanner": [both]}
        )

        sends = "; ".join(
            OFF_HOST_PLUGIN_SENDS[package] for package in (OFF_HOST_MODULE, SNYK_MODULE)
        )
        assert results.metadata.dropped_plugin_modules == {ACME_MODULE: sends}
        found = scan_incompleteness(results, gate=True)
        assert found.dropped_plugin_modules == ((ACME_MODULE, sends),)

    def test_a_class_a_trusted_module_covers_reads_complete(self, tmp_path, offered):
        """Control, green before and after the change: the same class, with its
        module named as the operator's, is kept, recorded nowhere, and the chain
        reads clean, so the cells above are not measuring the fixture."""
        clean = _scan_after_the_engines_moves(
            tmp_path,
            _tree_config_naming(),
            operator_modules=[ACME_MODULE],
            plugins=offered,
        )

        assert not getattr(clean.metadata, "dropped_plugin_modules", {})
        assert not scan_incompleteness(clean, gate=True)
        assert _compute_exit_code(clean, _options_of(tmp_path, gate=True)) == 0
        gate_fires, facts = assess_coverage(clean)
        assert gate_fires is False
        assert "dropped_plugin_modules" not in facts, (
            "a scan that dropped no class leaves the payload's keys as they were"
        )


class TestAnOffHostBaseThatARunningSubclassDerivesFrom:
    """An off-host base that only a class the scan runs derives from is no loss.

    A package of subclasses imports the off-host class it subclasses, and the scan
    is offered every class a module binds, so the selection leaves that base out
    although the operator named only the package of subclasses. The subclass runs and
    nothing the scan was asked for is lost, so the record, the results, the verdict
    and the exit status read the scan as complete. Each cell runs the engine's moves
    over a config from ``resolve_config`` and ends in the functions that decide. The
    controls are the selection those cells start from, and the same classes when the
    operator names nothing, so the subclass is left out too.
    """

    @pytest.fixture
    def classes(self):
        kics = _class("KicsScanner", f"{OFF_HOST_MODULE}.kics_scanner")
        return kics, _class("AcmeKics", ACME_MODULE, kics)

    @pytest.fixture
    def after_the_moves(self, tmp_path, classes):
        """The selection and the results of a scan whose operator names the module
        of the subclass, over a tree whose config names nothing."""
        kics, acme = classes
        repo = tmp_path / "repo"
        repo.mkdir(parents=True)
        (repo / ".ash.yaml").write_text(_tree_config_naming(), encoding="utf-8")
        config = resolve_config(source_dir=repo)
        selected = _the_engines_moves(config, [ACME_MODULE], {"scanner": [kics, acme]})
        results = _run_phase(
            tmp_path / "scan", [_scanner_double("only-mine")], config=config
        )
        return selected, results

    def test_the_subclass_is_selected_and_the_base_left_out(
        self, classes, after_the_moves
    ):
        """Control, green before and after the change: the selection the cells below
        start from."""
        _, acme = classes
        selected, _ = after_the_moves

        assert selected == {"scanner": [acme]}

    def test_the_scan_records_no_drop_for_the_base(self, after_the_moves):
        """Red before the change: the base the subclass imports is recorded."""
        _, results = after_the_moves

        assert not getattr(results.metadata, "dropped_plugin_modules", {})

    def test_the_scan_reads_complete_and_exits_zero_with_the_gate_on(
        self, tmp_path, after_the_moves
    ):
        """Red before the change: the scan exits 1 over plugins that all ran."""
        _, results = after_the_moves

        assert not scan_incompleteness(results, gate=True)
        assert _compute_exit_code(results, _options_of(tmp_path, gate=True)) == 0
        gate_fires, facts = assess_coverage(results)
        assert gate_fires is False
        assert not coverage_has_gap(facts)

    def test_a_base_with_no_subclass_the_scan_runs_is_still_a_drop(
        self, tmp_path, classes
    ):
        """Control, green before and after the change: with the operator naming
        nothing the subclass is left out too, and both are recorded."""
        kics, acme = classes

        results = _scan_after_the_engines_moves(
            tmp_path, _tree_config_naming(), plugins={"scanner": [kics, acme]}
        )

        reason = OFF_HOST_PLUGIN_SENDS[OFF_HOST_MODULE]
        assert results.metadata.dropped_plugin_modules == {
            ACME_MODULE: reason,
            f"{OFF_HOST_MODULE}.kics_scanner": reason,
        }
        assert _compute_exit_code(results, _options_of(tmp_path, gate=True)) == 1


class TestAModuleTheOperatorAlsoNamesIsNoDrop:
    """A module the scan imports as the operator's is not a dropped module.

    ``confine_plugin_modules`` takes its trusted list from the operator's config
    files and ``--config-overrides`` only, so a tree's entry for a package that
    ``--ash-plugin-modules`` or ``ASH_PLUGIN_MODULES`` also names was dropped and
    recorded although the engine imports the package and its plugins run. With the
    gate on, the scan then exited 1 and told the operator to pass the option they
    had passed. The match is on the module's real name, because the record shows an
    entry a file read from the environment as ``<value>``.
    """

    def test_the_scan_records_no_drop_for_it(self, tmp_path):
        """Red before the change: the tree's entry stays in the record."""
        results = _scan_after_the_engines_moves(
            tmp_path,
            _tree_config_naming(OFF_HOST_MODULE),
            operator_modules=[OFF_HOST_MODULE],
        )

        assert not getattr(results.metadata, "dropped_plugin_modules", {})

    def test_the_scan_reads_complete_and_exits_zero_with_the_gate_on(self, tmp_path):
        """Red before the change: the scan exits 1 over plugins that ran."""
        results = _scan_after_the_engines_moves(
            tmp_path,
            _tree_config_naming(OFF_HOST_MODULE),
            operator_modules=[OFF_HOST_MODULE],
        )

        assert not scan_incompleteness(results, gate=True)
        assert _compute_exit_code(results, _options_of(tmp_path, gate=True)) == 0
        gate_fires, facts = assess_coverage(results)
        assert gate_fires is False
        assert not coverage_has_gap(facts)

    def test_an_entry_the_tree_read_from_the_environment_is_no_drop_either(
        self, tmp_path, monkeypatch
    ):
        """Red before the change: the entry is recorded as ``<value>`` and never
        matched against the operator's list."""
        monkeypatch.setenv("ASH_TEST_FIRST_MODULE", OFF_HOST_MODULE)

        results = _scan_after_the_engines_moves(
            tmp_path, _TREE_READING_ONE, operator_modules=[OFF_HOST_MODULE]
        )

        assert not getattr(results.metadata, "dropped_plugin_modules", {})
        assert not scan_incompleteness(results, gate=True)
        assert _compute_exit_code(results, _options_of(tmp_path, gate=True)) == 0

    def test_only_the_module_the_operator_names_leaves_the_record(self, tmp_path):
        """Red before the change: both entries stay in the record."""
        results = _scan_after_the_engines_moves(
            tmp_path,
            _tree_config_naming(OFF_HOST_MODULE, SNYK_MODULE),
            operator_modules=[OFF_HOST_MODULE],
        )

        assert results.metadata.dropped_plugin_modules == {
            SNYK_MODULE: OFF_HOST_PLUGIN_SENDS[SNYK_MODULE]
        }
        assert _compute_exit_code(results, _options_of(tmp_path, gate=True)) == 1

    def test_an_environment_read_entry_goes_by_its_real_name_and_the_other_stays(
        self, tmp_path, monkeypatch
    ):
        """Red before the change: both entries stay in the record, under one key.

        Every entry a file reads from the environment is shown as ``<value>``, so
        the two drops share a key. The one the operator names goes and the other
        stays, and neither real name is in the record.
        """
        monkeypatch.setenv("ASH_TEST_FIRST_MODULE", OFF_HOST_MODULE)
        monkeypatch.setenv("ASH_TEST_SECOND_MODULE", SNYK_MODULE)

        results = _scan_after_the_engines_moves(
            tmp_path, _TREE_READING_TWO, operator_modules=[OFF_HOST_MODULE]
        )

        recorded = results.metadata.dropped_plugin_modules
        assert recorded == {"<value>": OFF_HOST_PLUGIN_SENDS[SNYK_MODULE]}
        assert OFF_HOST_MODULE not in str(recorded)
        assert SNYK_MODULE not in str(recorded)

    def test_a_key_two_environment_read_entries_share_goes_only_when_both_are_named(
        self, tmp_path, monkeypatch
    ):
        """Two drops of one package, each read from the environment, share one key of
        the record. The key goes when the operator names every module behind it, and
        a module the operator does not name keeps it."""
        submodule = f"{OFF_HOST_MODULE}.kics_scanner"
        monkeypatch.setenv("ASH_TEST_FIRST_MODULE", OFF_HOST_MODULE)
        monkeypatch.setenv("ASH_TEST_SECOND_MODULE", submodule)

        one = _scan_after_the_engines_moves(
            tmp_path / "one", _TREE_READING_TWO, operator_modules=[OFF_HOST_MODULE]
        )
        both = _scan_after_the_engines_moves(
            tmp_path / "both",
            _TREE_READING_TWO,
            operator_modules=[OFF_HOST_MODULE, submodule],
        )

        assert one.metadata.dropped_plugin_modules == {
            "<value>": OFF_HOST_PLUGIN_SENDS[OFF_HOST_MODULE]
        }
        assert _compute_exit_code(one, _options_of(tmp_path / "one", gate=True)) == 1
        assert not getattr(both.metadata, "dropped_plugin_modules", {})
        assert _compute_exit_code(both, _options_of(tmp_path / "both", gate=True)) == 0

    def test_the_same_tree_without_the_operator_naming_it_still_fails_the_gate(
        self, tmp_path
    ):
        """Control, green before and after the change: the drop stays a drop when
        nothing but the tree's config names the package."""
        results = _scan_after_the_engines_moves(
            tmp_path, _tree_config_naming(OFF_HOST_MODULE)
        )

        assert results.metadata.dropped_plugin_modules == {
            OFF_HOST_MODULE: OFF_HOST_PLUGIN_SENDS[OFF_HOST_MODULE]
        }
        assert _compute_exit_code(results, _options_of(tmp_path, gate=True)) == 1

    def test_an_environment_read_entry_nobody_names_is_still_recorded_as_value(
        self, tmp_path, monkeypatch
    ):
        """Control, green before and after the change."""
        monkeypatch.setenv("ASH_TEST_FIRST_MODULE", OFF_HOST_MODULE)

        results = _scan_after_the_engines_moves(tmp_path, _TREE_READING_ONE)

        assert results.metadata.dropped_plugin_modules == {
            "<value>": OFF_HOST_PLUGIN_SENDS[OFF_HOST_MODULE]
        }
        assert _compute_exit_code(results, _options_of(tmp_path, gate=True)) == 1

    def test_a_submodule_of_a_package_the_operator_names_stays_a_drop(self, tmp_path):
        """Control, green before and after the change: only the exact module name is
        matched. The loader imports each module as it is named, and whether the
        package's ``__init__`` brings in the submodule's plugins is not known here, so
        a match never removes a drop whose plugins did not run."""
        submodule = f"{OFF_HOST_MODULE}.kics_scanner"

        results = _scan_after_the_engines_moves(
            tmp_path,
            _tree_config_naming(submodule),
            operator_modules=[OFF_HOST_MODULE],
        )

        assert results.metadata.dropped_plugin_modules == {
            submodule: OFF_HOST_PLUGIN_SENDS[OFF_HOST_MODULE]
        }
        assert _compute_exit_code(results, _options_of(tmp_path, gate=True)) == 1
