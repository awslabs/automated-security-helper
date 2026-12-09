"""A baseline found in the scanned tree sets neither the plugins nor the filters.

The scanner looks for ``.ash/.secrets.baseline`` and ``.secrets.baseline`` in
the scanned tree. Its ``results`` mark known candidates (they stay in the
report as suppressed findings), and that is all a baseline found there does.
Its ``plugins_used`` and ``filters_used`` set the scan's plugins and filters
only when the operator named the baseline file from outside the scanned tree
and any git checkout holding the scan root, in a config the operator wrote, and
named no plugins of their own.

The same holds for a baseline the operator names that sits inside the tree, for
one that sits beside a scan root that does not hold the source directory, and
for one outside the tree that a config the operator did not write names. Each
case is asserted on what the scan runs with: the scanner's effective plugins
and filters, the warning it logs, and the candidates it marks.

The warning names what the baseline lists that the scan does not run as listed:
a plugin that does not run, a plugin that runs with other parameters (judged
against the parameters detect-secrets itself gives the plugin by default, so a
standard baseline's ``limit: 4.5`` is no difference), a filter that does not
apply, and a filter that runs with other parameters. A plugin or a filter the
baseline lists twice counts as its last entry. A baseline whose plugins and
filters all run as listed is reported at INFO, and one that lists no plugin and
no filter is not reported at all. A baseline that differs only in the
verification filter, which ASH applies only from the operator's own settings, is
reported at INFO as well: nothing it excludes is lost.

The warning's advice for keeping a baseline's exclusions is to copy the entries
of its ``filters_used`` into ``scan_settings.filters_used``, except its
``is_baseline_file`` entry, which would skip every file in the scanned tree whose
base name is the filename it records (no file at all when that filename has a
directory part). The advice is given only when a filter other than the
verification filter differs. It does not point at
``global_settings.ignore_paths``, whose entries are globs with a reason that drop
every scanner's findings under their path. For a baseline the scan reads from the
directory of an enclosing checkout, the text also says where its patterns are
written from, because a pattern copied as it is matches nothing.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    detect_secrets_scanner as scanner_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
    IS_BASELINE_FILE_FILTER,
    SHOULD_EXCLUDE_FILE_FILTER,
    WORDLIST_FILTER,
    DetectSecretsScanner,
    DetectSecretsScannerConfig,
    DetectSecretsScannerConfigOptions,
    DetectSecretsScanSettings,
    DetectSecretsScanSettingsFiltersUsed,
    DetectSecretsScanSettingsPluginsUsed,
)
from automated_security_helper.utils.log import ASH_LOGGER

pytestmark = [
    pytest.mark.unit,
    pytest.mark.usefixtures("no_tool_probes", "checkouts_below_tmp_path"),
]

SECRET_TYPE = "AWS Access Key"  # pragma: allowlist secret
# Not named for the word "secret": ASH scans its own tests, and detect-secrets'
# keyword detector reads a quoted value assigned to such a name as a secret.
EXCLUDE_VALUE_FILTER = "detect_secrets.filters.regex.should_exclude_secret"
EXCLUDE_LINE_FILTER = "detect_secrets.filters.regex.should_exclude_line"
SEQUENTIAL_FILTER = "detect_secrets.filters.heuristic.is_sequential_string"
NOT_APPLIED = "plugins and filters were not applied"
# What the scan runs instead, and what a baseline has to be for its settings to
# apply; the warning says both, whichever way the baseline was not taken.
WHAT_RUNS = (
    "the scan runs the plugins the configuration names, or the default plugins "
    "when it names none, with the configuration's own filters"
)
WHAT_APPLIES = (
    "apply only when the baseline file is outside the scanned tree and any git "
    "checkout that holds the scan root, the operator's own settings name it with "
    "baseline_file, and scan_settings.plugins_used is empty"
)
# What the groups of the warning are of: only what the baseline lists.
WHAT_DIFFERS = "What it lists that the scan does not run as listed: "
# The groups the warning lists, each only for what the scan does not run as the
# baseline lists it.
NOT_RUN = "plugins that do not run: "
OTHER_PARAMETERS = "plugins that run with other parameters: "
NOT_APPLIED_FILTERS = "filters that do not apply: "
OTHER_FILTER_PARAMETERS = "filters that run with other parameters: "
# What the INFO line says of a baseline that lists nothing the scan does not run.
SAME_AS_THE_RUN = "lists no plugin or filter that the scan does not run as listed"
# What the warning opens with for a baseline that is the operator's when
# scan_settings names plugins of its own: that list took precedence.
PLUGIN_LIST_TOOK_PRECEDENCE = (
    "is the operator's, but its plugins and filters were not applied: the "
    "operator's own plugin list (scan_settings.plugins_used) took precedence"
)
# What the text says of the filters the scan runs when the configuration lists none.
DEFAULT_FILTERS_STILL_APPLY = (
    "detect-secrets' default filters still apply when it lists none"
)
# What the text says of the verification filter: ASH policy, not an exclusion to copy.
NEVER_VERIFIES_FROM_REPOSITORY_FILES = (
    "ASH never verifies candidates from a repository's own files; only the "
    "operator's own settings (their config file outside every checkout, "
    "ASH_CONFIG, or --config-overrides) may name the verification filter, and "
    "offline mode turns verification off from every source"
)
# What the text says of a baseline read from a directory above the scanned one.
PATTERNS_WRITTEN_RELATIVE_TO = "its patterns are written relative to "
REWRITE_RELATIVE_TO_THE_SCANNED_DIRECTORY = (
    "rewrite a pattern you copy so that it is relative to the scanned directory"
)
# The warning's advice for keeping a baseline's exclusions: a copy of its filters
# but the one that skips files by name, what that entry would skip (every file
# whose base name is the filename it records, and no file when that filename has a
# directory part), and what listing a filter does to the defaults.
HOW_TO_KEEP_EXCLUSIONS = (
    "copy the entries you rely on from its filters_used into "
    f"scan_settings.filters_used, except its {IS_BASELINE_FILE_FILTER} entry, "
    "which would skip every file in the scanned tree whose base name is the "
    "filename it records (no file at all when that filename has a directory "
    "part); once any filter is listed there, detect-secrets' default filters no "
    "longer apply unless you list them too"
)
VERIFICATION_FILTER = (
    "detect_secrets.filters.common.is_ignored_due_to_verification_policies"
)
READ_FAILED = "Failed to read baseline file settings"
# Assembled at runtime so this file holds no key-shaped literal for ASH's own
# self-scan to report. AWS's documentation placeholder.
KEPT_SECRET = "".join(["AKIA", "IOSFODNN7", "EXAMPLE"])  # noqa: FLY002


def _baseline_document(results: dict | None = None) -> dict:
    return {
        "version": "1.5.0",
        "plugins_used": [
            {"name": "KeywordDetector"},
            {"name": "Base64HighEntropyString", "limit": 8.0},
        ],
        "filters_used": [
            {"path": EXCLUDE_VALUE_FILTER, "pattern": [".*"]},
            {"path": EXCLUDE_LINE_FILTER, "pattern": [".*"]},
        ],
        "results": results or {},
        "generated_at": "2026-01-01T00:00:00Z",
    }


def _scanner(
    tmp_path,
    monkeypatch,
    *,
    baseline_file: str | None = None,
    scanned_root: Path | None = None,
    scan_settings: DetectSecretsScanSettings | None = None,
    source_dir: Path | None = None,
):
    monkeypatch.chdir(tmp_path)
    context = PluginContext(
        source_dir=source_dir or tmp_path,
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    if scanned_root is not None:
        context.config._scanned_root = scanned_root
    values: dict = {}
    if baseline_file:
        values["baseline_file"] = baseline_file
    if scan_settings is not None:
        values["scan_settings"] = scan_settings
    return DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(**values)
        ),
    )


def _plugin_names(scanner) -> set[str]:
    return {item.name for item in scanner.config.options.scan_settings.plugins_used}


def _filter_paths(scanner) -> set[str]:
    return {item.path for item in scanner.config.options.scan_settings.filters_used}


def _default_plugin_names(tmp_path_factory, monkeypatch) -> set[str]:
    empty = tmp_path_factory.mktemp("empty-tree")
    return _plugin_names(_scanner(empty, monkeypatch))


def _not_applied_messages(caplog, level: int) -> list[str]:
    return [
        record.getMessage()
        for record in caplog.records
        if record.levelno == level and NOT_APPLIED in record.getMessage()
    ]


def _not_applied_warnings(caplog) -> list[str]:
    return _not_applied_messages(caplog, logging.WARNING)


def _standard_plugin_entries() -> list[dict]:
    """The plugin entries ``detect-secrets scan`` writes: every plugin, with the
    parameters it runs with when none are given."""
    from detect_secrets.core.plugins.util import (
        get_mapping_from_secret_type_to_class,
    )

    return [
        plugin_type().json()
        for plugin_type in get_mapping_from_secret_type_to_class().values()
    ]


def _standard_filter_entries(verification: bool = True) -> list[dict]:
    """The filters ``detect-secrets scan`` writes: the default ones and, unless
    ``--no-verify`` is given, the verification filter with its level."""
    from detect_secrets.settings import Settings

    entries = [
        {"path": path}
        for path in sorted(Settings().filters)
        if path not in Settings.DEFAULT_FILTERS
    ]
    if verification:
        entries.append({"path": VERIFICATION_FILTER, "min_level": 2})
    return entries


def _standard_baseline(verification: bool = True) -> dict:
    return {
        "version": "1.5.0",
        "plugins_used": _standard_plugin_entries(),
        "filters_used": _standard_filter_entries(verification),
        "results": {},
        "generated_at": "2026-01-01T00:00:00Z",
    }


def _listed(warning: str, label: str) -> list[str]:
    """The names the warning lists after ``label``, up to the next group or the
    end of the sentence."""
    assert label in warning, warning
    start = warning.index(label) + len(label)
    end = min(
        index
        for index in (warning.find("; ", start), warning.find(". ", start))
        if index != -1
    )
    return warning[start:end].split(", ")


def _assert_the_baselines_settings_were_not_applied(
    scanner, defaults: set[str], caplog
) -> None:
    """The scan runs the default plugins and none of the baseline's filters,
    and says so once."""
    assert scanner._baseline_in_use()
    assert _plugin_names(scanner) == defaults
    assert "AWSKeyDetector" in _plugin_names(scanner)
    assert not any(
        getattr(item, "limit", None) == 8.0
        for item in scanner.config.options.scan_settings.plugins_used
    )
    assert EXCLUDE_VALUE_FILTER not in _filter_paths(scanner)
    assert EXCLUDE_LINE_FILTER not in _filter_paths(scanner)
    warnings = _not_applied_warnings(caplog)
    assert len(warnings) == 1, warnings
    # Named for what differs from the run: the limit the baseline raised to 8.0,
    # and the filters. KeywordDetector runs as the baseline lists it, so it is
    # not named as left out.
    assert _listed(warnings[0], OTHER_PARAMETERS) == ["Base64HighEntropyString"]
    assert "KeywordDetector" not in warnings[0]
    assert NOT_RUN not in warnings[0]
    assert sorted(_listed(warnings[0], NOT_APPLIED_FILTERS)) == sorted(
        [EXCLUDE_VALUE_FILTER, EXCLUDE_LINE_FILTER]
    )
    assert WHAT_RUNS in warnings[0]
    assert WHAT_APPLIES in warnings[0]
    # The scan does not always run the default plugins: it runs the ones the
    # configuration names, so the warning must not claim the defaults.
    assert "the scan uses the default plugins" not in warnings[0]


def test_a_baseline_in_the_tree_leaves_the_default_plugins_and_filters(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_baseline_document()), encoding="utf-8"
    )
    defaults = _default_plugin_names(tmp_path_factory, monkeypatch)
    assert "AWSKeyDetector" in defaults

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch)

    _assert_the_baselines_settings_were_not_applied(scanner, defaults, caplog)
    assert ".secrets.baseline" in _not_applied_warnings(caplog)[0]


@pytest.mark.parametrize("named", [".secrets.baseline", "config/team.baseline"])
def test_a_baseline_the_operator_names_inside_the_tree_sets_neither(
    tmp_path, tmp_path_factory, monkeypatch, caplog, named
):
    """Naming the file does not make it the operator's when it sits in the
    scanned tree: it is the repository's file, so an org-wide
    ``baseline_file: .secrets.baseline`` does not let each repository choose
    its plugins and filters."""
    target = tmp_path / named
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(_baseline_document()), encoding="utf-8")
    defaults = _default_plugin_names(tmp_path_factory, monkeypatch)

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch, baseline_file=named)

    assert scanner._baseline_from_option
    assert scanner._baseline_entries_trusted() is False
    _assert_the_baselines_settings_were_not_applied(scanner, defaults, caplog)


def test_a_found_baseline_under_a_scan_root_that_does_not_hold_the_source(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """The scan root the configuration names (the workspace root, in workspace
    mode) may not hold the source directory, and then no checkout reason
    speaks against the tree's own baseline. It is still the repository's: a
    baseline the scan found is never the operator's."""
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_baseline_document()), encoding="utf-8"
    )
    elsewhere = tmp_path_factory.mktemp("elsewhere")
    defaults = _default_plugin_names(tmp_path_factory, monkeypatch)

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch, scanned_root=elsewhere)

    assert not scanner._baseline_from_option
    # The premise: no checkout reason speaks against the tree's own baseline,
    # so only the "a found baseline is the repository's" rule refuses it.
    assert scanner._baseline_checkout_reason() is None
    assert scanner._baseline_entries_trusted() is False
    _assert_the_baselines_settings_were_not_applied(scanner, defaults, caplog)


def test_a_baseline_the_operator_names_outside_the_tree_still_sets_them(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    operator_dir = tmp_path_factory.mktemp("operator")
    named = operator_dir / "shared.baseline"
    named.write_text(json.dumps(_baseline_document()), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch, baseline_file=str(named))

    assert scanner._baseline_entries_trusted()
    assert _plugin_names(scanner) == {"KeywordDetector", "Base64HighEntropyString"}
    assert EXCLUDE_VALUE_FILTER in _filter_paths(scanner)
    assert EXCLUDE_LINE_FILTER in _filter_paths(scanner)
    assert _not_applied_warnings(caplog) == []


def test_a_trusted_baseline_does_not_replace_the_plugins_the_operator_pinned(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """A trusted baseline fills in the settings the operator left empty. The
    operator who named plugins has chosen them, and the option's documentation
    gives ``scan_settings`` precedence over the baseline, so neither the
    baseline's plugins nor its filters are loaded. The exclusions among those
    filters stop applying, and the operator asked for the baseline, so the scan
    says so: one warning that opens with the operator's plugin list taking
    precedence and names what the baseline lists that the scan does not run."""
    operator_dir = tmp_path_factory.mktemp("operator")
    named = operator_dir / "shared.baseline"
    named.write_text(json.dumps(_baseline_document()), encoding="utf-8")
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(
            tmp_path, monkeypatch, baseline_file=str(named), scan_settings=pinned
        )

    assert scanner._baseline_entries_trusted()
    assert _plugin_names(scanner) == {"JwtTokenDetector"}
    assert EXCLUDE_VALUE_FILTER not in _filter_paths(scanner)
    assert EXCLUDE_LINE_FILTER not in _filter_paths(scanner)
    warnings = _not_applied_warnings(caplog)
    assert len(warnings) == 1, warnings
    (warning,) = warnings
    assert PLUGIN_LIST_TOOK_PRECEDENCE in warning
    assert "shared.baseline" in warning
    # The baseline is the operator's, so the lead of the other cases is false of it.
    assert "was not taken as the operator's" not in warning
    assert sorted(_listed(warning, NOT_RUN)) == [
        "Base64HighEntropyString",
        "KeywordDetector",
    ]
    assert sorted(_listed(warning, NOT_APPLIED_FILTERS)) == sorted(
        [EXCLUDE_VALUE_FILTER, EXCLUDE_LINE_FILTER]
    )


def test_a_trusted_baseline_that_lists_what_the_pinned_plugins_run_is_reported_at_info(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """Control: the operator's plugin list took precedence, and the baseline
    lists nothing the scan does not run as listed, so it is said at INFO, as for
    any baseline that runs as listed."""
    named = tmp_path_factory.mktemp("operator") / "shared.baseline"
    named.write_text(
        json.dumps(
            {
                "version": "1.5.0",
                "plugins_used": [{"name": "JwtTokenDetector"}],
                "results": {},
            }
        ),
        encoding="utf-8",
    )
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        _scanner(tmp_path, monkeypatch, baseline_file=str(named), scan_settings=pinned)

    assert _not_applied_warnings(caplog) == []
    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert PLUGIN_LIST_TOOK_PRECEDENCE in info
    assert SAME_AS_THE_RUN in info


def test_a_baseline_outside_the_tree_named_by_a_config_the_operator_did_not_write(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """The scanned repository carries a config of its own, so the
    ``baseline_file`` handed to the scanner is not recorded as the operator's.
    The baseline sits outside the tree and every checkout, yet neither its
    settings nor its entries are trusted."""
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "repo"
    source.mkdir()
    (source / ".ash.yaml").write_text("project_name: repository\n", encoding="utf-8")
    output = tmp_path / "out"
    work = output / ASH_WORK_DIR_NAME
    work.mkdir(parents=True)
    named = tmp_path_factory.mktemp("operator") / "shared.baseline"
    named.write_text(json.dumps(_baseline_document()), encoding="utf-8")
    defaults = _plugin_names(
        DetectSecretsScanner(
            context=PluginContext(
                source_dir=source,
                output_dir=output,
                work_dir=work,
                config=resolve_config(source_dir=source),
            ),
            config=DetectSecretsScannerConfig(),
        )
    )

    with caplog.at_level(logging.WARNING):
        scanner = DetectSecretsScanner(
            config=DetectSecretsScannerConfig(
                options=DetectSecretsScannerConfigOptions(baseline_file=str(named))
            ),
            config_from_context=True,
            context=PluginContext(
                source_dir=source,
                output_dir=output,
                work_dir=work,
                config=resolve_config(source_dir=source),
            ),
        )

    assert scanner._baseline_from_option
    assert scanner._baseline_checkout_reason() is None
    assert scanner._baseline_entries_trusted() is False
    _assert_the_baselines_settings_were_not_applied(scanner, defaults, caplog)


def test_a_baseline_in_the_tree_still_marks_its_known_candidates(tmp_path, monkeypatch):
    scanner = _scanner_over_a_marking_baseline(tmp_path, monkeypatch)

    report = _scan_with_the_candidate_found(scanner, tmp_path, monkeypatch)

    (result,) = report.runs[0].results
    assert result.suppressions


@pytest.mark.parametrize("key", ["plugins_used", "filters_used"])
@pytest.mark.parametrize("value", [1, True, 2.5])
def test_a_baseline_whose_settings_are_not_lists_still_marks_its_candidates(
    tmp_path, monkeypatch, caplog, key, value
):
    """A tree baseline's settings are never applied, so their shape is not a
    reason to drop the baseline: a ``plugins_used`` or ``filters_used`` that is
    a number or a flag leaves the parsed document in place and its ``results``
    still mark, with no read failure reported. The settings block does not read
    a tree baseline's settings, so only the warning reads the value, and it
    takes a list only when it is one."""
    with caplog.at_level(logging.WARNING):
        scanner = _scanner_over_a_marking_baseline(
            tmp_path, monkeypatch, settings={key: value}
        )

    assert not any(READ_FAILED in record.getMessage() for record in caplog.records)
    assert scanner._baseline_document is not None
    report = _scan_with_the_candidate_found(scanner, tmp_path, monkeypatch)
    (result,) = report.runs[0].results
    assert result.suppressions


@pytest.mark.parametrize("key", ["plugins_used", "filters_used"])
@pytest.mark.parametrize(
    "value",
    [["AWSKeyDetector"], [1], [None], [["x"]]],
    ids=["string-entry", "number-entry", "null-entry", "list-entry"],
)
def test_a_baseline_whose_settings_hold_entries_that_are_not_mappings_still_marks(
    tmp_path, monkeypatch, caplog, key, value
):
    """A list whose entries are not mappings is still a list: the warning skips
    the entry, the constructor returns, no read failure is reported and the
    baseline's ``results`` still mark. The repository chooses these entries, so
    a raise here would let it keep the scanner out of the run. The settings
    block does not read a tree baseline's settings, so only the warning meets
    the entries."""
    with caplog.at_level(logging.WARNING):
        scanner = _scanner_over_a_marking_baseline(
            tmp_path, monkeypatch, settings={key: value}
        )

    assert not any(READ_FAILED in record.getMessage() for record in caplog.records)
    assert scanner._baseline_document is not None
    report = _scan_with_the_candidate_found(scanner, tmp_path, monkeypatch)
    (result,) = report.runs[0].results
    assert result.suppressions


def _scanner_over_a_marking_baseline(
    tmp_path, monkeypatch, *, settings: dict | None = None, scan_settings=None
):
    """A scanner over a tree whose ``.secrets.baseline`` lists the candidate in
    ``settings.py``, with *settings* written over the baseline's own."""
    from detect_secrets.core.potential_secret import PotentialSecret

    (tmp_path / "settings.py").write_text(f"KEY = '{KEPT_SECRET}'\n", encoding="utf-8")
    entries = {
        "settings.py": [
            {
                "type": SECRET_TYPE,
                "hashed_secret": PotentialSecret.hash_secret(KEPT_SECRET),
                "line_number": 1,
                "is_secret": False,
            }
        ]
    }
    document = _baseline_document(entries)
    document.update(settings or {})
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")
    return _scanner(tmp_path, monkeypatch, scan_settings=scan_settings)


def _scan_with_the_candidate_found(scanner, tmp_path, monkeypatch):
    from detect_secrets.core.potential_secret import PotentialSecret

    from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
        _detect_secrets_api,
    )

    def scanned(self, **kwargs):
        collection_cls, _, _ = _detect_secrets_api()
        collection = collection_cls()
        collection.root = self._secrets_collection.root
        collection["settings.py"].add(
            PotentialSecret(
                SECRET_TYPE, "settings.py", secret=KEPT_SECRET, line_number=1
            )
        )
        return collection

    monkeypatch.setattr(type(scanner), "_scan_in_worker", scanned)
    return scanner.scan(target=Path(tmp_path), target_type="source")


# ---------------------------------------------------------------------------
# What the warning prints
# ---------------------------------------------------------------------------


def test_a_baseline_that_lists_what_the_scan_runs_draws_no_warning(
    tmp_path, monkeypatch, caplog
):
    """``detect-secrets scan --no-verify`` writes every plugin with the
    parameters it runs with by default, the filters it has by default, and the
    filter that names the baseline file itself, which ASH never hands the
    worker. A baseline of that shape lists nothing the scan does not run, so
    the scan says so at INFO and warns of nothing: a warning here would name
    plugins that are running."""
    document = _standard_baseline(verification=False)
    document["filters_used"].append(
        {"path": IS_BASELINE_FILE_FILTER, "filename": ".secrets.baseline"}
    )
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        scanner = _scanner(tmp_path, monkeypatch)

    assert scanner._baseline_in_use()
    assert _not_applied_warnings(caplog) == []
    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert SAME_AS_THE_RUN in info
    assert WHAT_RUNS in info
    assert ".secrets.baseline" in info
    assert "AWSKeyDetector" not in info


def test_a_default_baseline_is_named_only_for_its_verification_filter(
    tmp_path, monkeypatch, caplog
):
    """Without ``--no-verify``, ``detect-secrets scan`` also writes the
    verification filter. ASH applies that filter only from the operator's own
    settings, so a baseline in the tree that lists it is named for that filter
    and nothing else the scan runs. That is ASH policy and not a lost exclusion,
    so it is said at INFO, with the policy in place of advice to copy a filter
    that would turn verification on."""
    document = _standard_baseline()
    document["filters_used"].append(
        {"path": IS_BASELINE_FILE_FILTER, "filename": ".secrets.baseline"}
    )
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        _scanner(tmp_path, monkeypatch)

    assert _not_applied_warnings(caplog) == []
    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert _listed(info, NOT_APPLIED_FILTERS) == [VERIFICATION_FILTER]
    assert NOT_RUN not in info
    assert OTHER_PARAMETERS not in info
    assert OTHER_FILTER_PARAMETERS not in info
    assert NEVER_VERIFIES_FROM_REPOSITORY_FILES in info
    assert "copy the entries" not in info


def test_the_warning_names_only_the_filters_the_scan_does_not_run(
    tmp_path, monkeypatch, caplog
):
    """The default filters run whether or not the baseline lists them, and the
    filter that names the baseline file is one ASH never hands the worker. What
    the scan does not apply is the verification filter and the filters the
    baseline adds."""
    document = _standard_baseline(verification=False)
    document["filters_used"] += [
        {"path": IS_BASELINE_FILE_FILTER, "filename": ".secrets.baseline"},
        {"path": VERIFICATION_FILTER, "min_level": 2},
        {"path": EXCLUDE_VALUE_FILTER, "pattern": ["PLANTED-FILTER-PATTERN"]},
    ]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert sorted(_listed(warning, NOT_APPLIED_FILTERS)) == sorted(
        [VERIFICATION_FILTER, EXCLUDE_VALUE_FILTER]
    )
    assert NOT_RUN not in warning
    assert OTHER_PARAMETERS not in warning
    assert "PLANTED-FILTER-PATTERN" not in warning


def test_a_plugin_is_named_when_its_parameters_differ_and_its_values_are_not(
    tmp_path, monkeypatch, caplog
):
    """Judged against the parameters detect-secrets gives each plugin when none
    are listed: a baseline's ``limit: 4.5`` on Base64HighEntropyString is the
    default, so that plugin is not named, while a raised limit on
    HexHighEntropyString and a keyword exclusion are."""
    document = _standard_baseline(verification=False)
    for entry in document["plugins_used"]:
        if entry["name"] == "HexHighEntropyString":
            entry["limit"] = 3.14159
        elif entry["name"] == "KeywordDetector":
            entry["keyword_exclude"] = "PLANTED-KEYWORD-PATTERN"
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert sorted(_listed(warning, OTHER_PARAMETERS)) == [
        "HexHighEntropyString",
        "KeywordDetector",
    ]
    assert NOT_RUN not in warning
    assert "Base64HighEntropyString" not in warning
    assert "3.14159" not in warning
    assert "PLANTED-KEYWORD-PATTERN" not in warning


@pytest.mark.parametrize(
    ("limits", "named"),
    [([4.5, 2.0], True), ([2.0, 4.5], False)],
    ids=["the-last-differs", "the-last-is-the-default"],
)
def test_a_plugin_listed_twice_is_judged_by_its_last_entry(
    tmp_path, monkeypatch, caplog, limits, named
):
    """detect-secrets keeps the last entry of a plugin listed twice
    (``Settings.configure_plugins``), so that is the entry the baseline would
    have run, whatever order the two are in."""
    document = _standard_baseline(verification=False)
    document["plugins_used"] = [
        entry
        for entry in document["plugins_used"]
        if entry["name"] != "Base64HighEntropyString"
    ] + [{"name": "Base64HighEntropyString", "limit": limit} for limit in limits]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        _scanner(tmp_path, monkeypatch)

    if named:
        (warning,) = _not_applied_warnings(caplog)
        assert _listed(warning, OTHER_PARAMETERS) == ["Base64HighEntropyString"]
    else:
        assert _not_applied_warnings(caplog) == []
        (info,) = _not_applied_messages(caplog, logging.INFO)
        assert SAME_AS_THE_RUN in info


def _scanner_with_own_filter_pattern(tmp_path, monkeypatch, pattern: list[str]):
    """A scanner whose operator settings list ``EXCLUDE_VALUE_FILTER`` with
    *pattern*, over the baseline written to ``tmp_path``."""
    own = DetectSecretsScanSettings(
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(
                path=EXCLUDE_VALUE_FILTER, pattern=pattern
            )
        ]
    )
    return _scanner(tmp_path, monkeypatch, scan_settings=own)


@pytest.mark.parametrize(
    ("baseline_patterns", "named"),
    [
        ([["^baseline/"]], True),
        ([["^operator/"]], False),
        ([["^operator/"], ["^baseline/"]], True),
        ([["^baseline/"], ["^operator/"]], False),
    ],
    ids=[
        "other-pattern",
        "same-pattern",
        "listed-twice-the-last-differs",
        "listed-twice-the-last-is-the-same",
    ],
)
def test_a_filter_the_operator_lists_with_other_parameters_is_named(
    tmp_path, monkeypatch, caplog, baseline_patterns, named
):
    """Filters are judged as plugins are, by path and by the parameters each
    runs with. The operator's own entry for a path is the one that runs, so the
    baseline's entry for that path is named when its pattern differs (the last
    entry of a path counts, as detect-secrets keeps it), by path and never by
    pattern."""
    document = _standard_baseline(verification=False)
    document["filters_used"] = [
        {"path": EXCLUDE_VALUE_FILTER, "pattern": pattern}
        for pattern in baseline_patterns
    ]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        _scanner_with_own_filter_pattern(tmp_path, monkeypatch, ["^operator/"])

    if named:
        (warning,) = _not_applied_warnings(caplog)
        assert _listed(warning, OTHER_FILTER_PARAMETERS) == [EXCLUDE_VALUE_FILTER]
        assert NOT_APPLIED_FILTERS not in warning
        assert NOT_RUN not in warning
        assert OTHER_PARAMETERS not in warning
        assert "^baseline/" not in warning
        assert "^operator/" not in warning
    else:
        assert _not_applied_warnings(caplog) == []
        (info,) = _not_applied_messages(caplog, logging.INFO)
        assert SAME_AS_THE_RUN in info


def test_a_value_the_cut_would_split_is_hidden_before_the_cut(
    tmp_path, monkeypatch, caplog
):
    """A name is redacted and then cut. Cut first, an environment value that
    crosses the cut is split in two, neither half is a value any more, and the
    first half is printed."""
    value = "".join(chr(ord("a") + (index * 7) % 26) for index in range(100))
    document = _baseline_document()
    document["plugins_used"] = [{"name": "p" * 70 + value}]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(
        DetectSecretsScanner, "_environment_values", lambda self: (value,)
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert "p" * 70 in warning
    assert value[:8] not in warning


def test_the_warning_names_the_baselines_plugins_the_configuration_does_not_run(
    tmp_path, monkeypatch, caplog
):
    """A configuration that names plugins runs those and no others, so what the
    baseline lists beyond them does not run. The plugin both name, with the
    parameters it has by default, runs as the baseline lists it."""
    document = _baseline_document()
    document["plugins_used"] = [
        {"name": "JwtTokenDetector"},
        {"name": "AWSKeyDetector"},
        {"name": "SlackDetector"},
    ]
    document["filters_used"] = []
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch, scan_settings=pinned)

    (warning,) = _not_applied_warnings(caplog)
    assert sorted(_listed(warning, NOT_RUN)) == ["AWSKeyDetector", "SlackDetector"]
    assert OTHER_PARAMETERS not in warning
    assert "JwtTokenDetector" not in warning
    assert WHAT_APPLIES in warning


def test_the_warning_is_bounded_whatever_the_baseline_lists(
    tmp_path, monkeypatch, caplog
):
    """The lists are the repository's. At most twenty names of at most eighty
    characters are printed per group, and the rest is counted, so a baseline
    that lists thousands of long names gives one short record."""
    document = _baseline_document()
    document["plugins_used"] = [
        {"name": f"Plugin{i}-" + "x" * 500} for i in range(5000)
    ]
    document["filters_used"] = [
        {"path": f"detect_secrets.filters.f{i}." + "y" * 500} for i in range(5000)
    ]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert len(warning) < 8000, len(warning)
    for label in (NOT_RUN, NOT_APPLIED_FILTERS):
        names = _listed(warning, label)
        assert len(names) == 21, names
        assert names[-1] == "and 4980 more"
        assert all(len(name) <= 83 for name in names[:-1]), names


def test_the_warning_is_bounded_when_the_names_are_control_characters(
    tmp_path, monkeypatch, caplog
):
    """A control character is shown as an escape of up to ten characters, so a
    name is cut by what it shows and not by what it holds: names of newlines
    and of right-to-left overrides give a record as short as names of letters."""
    override = chr(0x202E)
    document = _baseline_document()
    document["plugins_used"] = [{"name": "\n" * 200 + str(i)} for i in range(5000)]
    document["filters_used"] = [{"path": override * 200 + str(i)} for i in range(5000)]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert len(warning) < 8000, len(warning)
    assert "\n" not in warning
    assert override not in warning
    for label in (NOT_RUN, NOT_APPLIED_FILTERS):
        names = _listed(warning, label)
        assert len(names) == 21, names
        assert names[-1] == "and 4980 more"
        assert all(len(name) <= 83 for name in names[:-1]), names


def test_the_same_baseline_is_reported_once_per_scanner(tmp_path, monkeypatch, caplog):
    """The options are processed again when a different configuration is swapped
    in before the scan, and by any caller that builds the scanner again; the
    second pass says nothing the first did not."""
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_baseline_document()), encoding="utf-8"
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch)
        scanner._process_config_options()

    assert len(_not_applied_warnings(caplog)) == 1


def test_the_warning_prints_no_plugin_parameter_and_no_filter_pattern(
    tmp_path, monkeypatch, caplog
):
    document = _baseline_document()
    document["plugins_used"] = [
        {"name": "Base64HighEntropyString", "limit": 7.77},
        {"name": "KeywordDetector", "keyword_exclude": "PLANTED-KEYWORD-PATTERN"},
    ]
    document["filters_used"] = [
        {"path": EXCLUDE_VALUE_FILTER, "pattern": ["PLANTED-FILTER-PATTERN"]}
    ]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert "Base64HighEntropyString" in warning
    assert "KeywordDetector" in warning
    assert EXCLUDE_VALUE_FILTER in warning
    for planted in ("7.77", "PLANTED-KEYWORD-PATTERN", "PLANTED-FILTER-PATTERN"):
        assert planted not in warning


def test_the_warning_prints_no_name_or_path_that_is_not_a_string(
    tmp_path, monkeypatch, caplog
):
    """A baseline's entry can hold anything. A name or a path that is not a
    string is counted at most, and no value of it is printed."""
    document = _baseline_document()
    document["plugins_used"] = [
        {"name": "Base64HighEntropyString", "limit": 6.02},
        {"name": {"limit": 5.55, "note": "PLANTED-NAME-MAPPING"}},
        {"name": ["PLANTED-NAME-LIST"]},
        {"name": 424242},
    ]
    document["filters_used"] = [
        {"path": EXCLUDE_VALUE_FILTER, "pattern": ["PLANTED-FILTER-PATTERN"]},
        {"path": {"pattern": "PLANTED-PATH-MAPPING"}},
        {"path": 737373},
    ]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch)

    assert scanner._baseline_document is not None
    assert not any(READ_FAILED in record.getMessage() for record in caplog.records)
    (warning,) = _not_applied_warnings(caplog)
    assert "Base64HighEntropyString" in warning
    assert EXCLUDE_VALUE_FILTER in warning
    for planted in (
        "6.02",
        "5.55",
        "PLANTED-NAME-MAPPING",
        "PLANTED-NAME-LIST",
        "424242",
        "PLANTED-FILTER-PATTERN",
        "PLANTED-PATH-MAPPING",
        "737373",
    ):
        assert planted not in warning


@pytest.mark.parametrize(
    "document, named, absent",
    [
        (
            {"plugins_used": [{"name": "Base64HighEntropyString", "limit": 7.5}]},
            f"{OTHER_PARAMETERS}Base64HighEntropyString",
            EXCLUDE_VALUE_FILTER,
        ),
        (
            {"filters_used": [{"path": EXCLUDE_VALUE_FILTER, "pattern": [".*"]}]},
            f"{NOT_APPLIED_FILTERS}{EXCLUDE_VALUE_FILTER}",
            "Base64HighEntropyString",
        ),
    ],
    ids=["only-plugins", "only-filters"],
)
def test_the_warning_fires_for_a_baseline_that_lists_only_one_kind(
    tmp_path, monkeypatch, caplog, document, named, absent
):
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps({"version": "1.5.0", "results": {}, **document}), encoding="utf-8"
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert named in warning
    assert absent not in warning


@pytest.mark.parametrize("spelling", ["parent-segment", "dot-segment", "link"])
def test_the_warning_hides_a_baseline_path_read_from_the_environment(
    tmp_path, tmp_path_factory, monkeypatch, caplog, spelling
):
    """``baseline_file`` written from an environment value that resolves into
    the scanned tree through ``..``, a ``.`` segment or a link: the warning
    prints the path the scan reads, which is not the text the operator wrote,
    so hiding the written value alone leaves the resolved path in clear."""
    name = "operator-baseline-from-environment.json"
    target = tmp_path / name
    target.write_text(json.dumps(_baseline_document()), encoding="utf-8")
    if spelling == "parent-segment":
        written = f"../{tmp_path.name}/{name}"
    elif spelling == "dot-segment":
        written = f"{tmp_path}{os.sep}.{os.sep}{name}"
    else:
        alias = tmp_path_factory.mktemp("links") / "alias-to-the-tree"
        try:
            alias.symlink_to(tmp_path, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:  # pragma: no cover - Windows
            pytest.skip(f"symlinks unavailable on this platform: {exc}")
        written = f"{alias}{os.sep}{name}"
    monkeypatch.setattr(
        DetectSecretsScanner, "_environment_values", lambda self: (written,)
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch, baseline_file=written)

    assert scanner._baseline_in_use()
    (warning,) = _not_applied_warnings(caplog)
    assert "Base64HighEntropyString" in warning
    assert written not in warning
    assert name not in warning
    for printed in (target, target.resolve()):
        assert str(printed) not in warning
        assert printed.as_posix() not in warning


def test_the_warning_hides_an_environment_value_that_is_part_of_a_found_baselines_path(
    tmp_path, monkeypatch, caplog
):
    """A baseline the scan found is not written as ``baseline_file``, so the
    path-spelling needles add nothing: the environment values themselves are
    what hides the part of the path an operator read from the environment (a
    checkout directory, say), in both spellings of the directory."""
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_baseline_document()), encoding="utf-8"
    )
    values = tuple(dict.fromkeys((str(tmp_path), str(tmp_path.resolve()))))
    monkeypatch.setattr(
        DetectSecretsScanner, "_environment_values", lambda self: values
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch)

    assert scanner._baseline_in_use()
    (warning,) = _not_applied_warnings(caplog)
    for value in values:
        assert value not in warning
    assert ".secrets.baseline" in warning


@pytest.mark.parametrize(
    "document",
    [
        {"version": "1.5.0", "results": {}},
        {"version": "1.5.0", "results": {}, "plugins_used": [], "filters_used": []},
    ],
    ids=["no-settings-keys", "empty-lists"],
)
def test_a_baseline_that_lists_no_plugin_and_no_filter_draws_no_warning(
    tmp_path, monkeypatch, caplog, document
):
    """There is nothing to say was not applied, so nothing is said."""
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch)

    assert scanner._baseline_in_use()
    assert scanner._baseline_document is not None
    assert _not_applied_warnings(caplog) == []


def test_the_warning_says_what_the_scan_runs_when_the_configuration_names_plugins(
    tmp_path, monkeypatch, caplog
):
    """A configuration that names plugins keeps them: the scan does not fall
    back to the defaults, and the warning does not say it does."""
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_baseline_document()), encoding="utf-8"
    )
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch, scan_settings=pinned)

    assert _plugin_names(scanner) == {"JwtTokenDetector"}
    (warning,) = _not_applied_warnings(caplog)
    assert WHAT_RUNS in warning
    assert WHAT_APPLIES in warning
    assert WHAT_DIFFERS in warning
    assert "the scan uses the default plugins" not in warning
    # The two the baseline lists beyond the configuration's one do not run.
    assert sorted(_listed(warning, NOT_RUN)) == [
        "Base64HighEntropyString",
        "KeywordDetector",
    ]


def test_the_warning_advises_copying_filters_used_and_not_global_ignore_paths(
    tmp_path, monkeypatch, caplog
):
    """The advice for keeping a baseline's exclusions is a copy of its filters,
    the same filters with the same patterns, but for the one that skips files by
    name, and it says what listing a filter does to detect-secrets' default
    filters. It does not send the exclusions to ``global_settings.ignore_paths``:
    those entries are globs with a reason, and each drops the findings of every
    scanner under its path, which is more than the baseline's regular expressions
    did for detect-secrets alone.

    Red at a5a3a352: the sentence names no entry to leave out of the copy.
    Red at e3ced6bf: the sentence says the entry would skip "every file of the
    baseline's name in the scanned tree", where the advice now says every file
    whose base name is the filename the entry records, and no file when that
    filename has a directory part."""
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_baseline_document()), encoding="utf-8"
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert HOW_TO_KEEP_EXCLUSIONS in warning
    assert "ignore_paths" not in warning


def test_the_warning_is_text_that_markup_does_not_read(tmp_path, monkeypatch, caplog):
    """A plugin name is the repository's text. The record is logged as text,
    so a name that looks like a markup tag is printed as written."""
    document = _baseline_document()
    document["plugins_used"] = [{"name": "[bold]Styled[/bold]"}]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (record,) = [r for r in caplog.records if NOT_APPLIED in r.getMessage()]
    assert getattr(record, "markup", None) is False
    assert "[bold]Styled[/bold]" in record.getMessage()


def test_the_warning_is_one_line_whatever_a_name_holds(tmp_path, monkeypatch, caplog):
    """A newline in a plugin name or a filter path would start a line the
    repository chose. The warning is one record on one line, the newline shown
    as an escape."""
    document = _baseline_document()
    document["plugins_used"] = [{"name": "First\n2026-01-01 00:00:00 INFO forged"}]
    document["filters_used"] = [{"path": "second\r\nforged.filter"}]
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert "\n" not in warning
    assert "\r" not in warning
    assert "First\\x0a2026-01-01" in warning
    assert "second\\x0d\\x0aforged.filter" in warning


# ---------------------------------------------------------------------------
# An entry copied from the baseline is no difference
# ---------------------------------------------------------------------------


def _word_list_package_is_installed(monkeypatch) -> None:
    """The word list filter needs the optional ``pyahocorasick`` package, which this
    environment may not have. What these tests assert on is the comparison."""
    monkeypatch.setattr(scanner_module, "_module_importable", lambda name: True)


def _tree_baseline_listing(directory: Path, filters: list[dict]) -> None:
    """A ``.secrets.baseline`` in *directory* that lists the plugin every scan runs
    as listed, and *filters*."""
    document = {
        "version": "1.5.0",
        "plugins_used": [{"name": "AWSKeyDetector"}],
        "filters_used": filters,
        "results": {},
    }
    (directory / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")


@pytest.mark.parametrize(
    "written",
    [
        {"file_name": "words.txt"},
        {"min_length": 3, "file_name": "words.txt", "file_hash": "0" * 40},
    ],
    ids=["file-name-only", "as-detect-secrets-writes-it"],
)
def test_a_word_list_filter_copied_exactly_from_the_baseline_is_not_named(
    tmp_path, monkeypatch, caplog, written
):
    """The warning advises copying the entries one relies on from the baseline's
    ``filters_used`` into ``scan_settings.filters_used``. The scan rewrites the
    copy before it runs it: a word list's name is made absolute, and its
    ``min_length`` and ``file_hash`` are filled in. The comparison read the copy as
    rewritten and the baseline's entry as written, so an exact copy was named as a
    filter that runs with other parameters on every scan, and following the advice
    never cleared the warning."""
    _word_list_package_is_installed(monkeypatch)
    (tmp_path / "words.txt").write_text("EXAMPLEWORD\n", encoding="utf-8")
    entry = {"path": WORDLIST_FILTER, **written}
    _tree_baseline_listing(tmp_path, [entry])
    copied = DetectSecretsScanSettings(filters_used=[entry])

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        scanner = _scanner(tmp_path, monkeypatch, scan_settings=copied)

    # The premise: the copy is kept, rewritten with the file's absolute name.
    (kept,) = scanner.config.options.scan_settings.filters_used
    assert kept.file_name == Path(os.path.realpath(tmp_path / "words.txt")).as_posix()
    assert _not_applied_warnings(caplog) == []
    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert SAME_AS_THE_RUN in info


def test_a_word_list_filter_that_names_another_file_is_still_named(
    tmp_path, monkeypatch, caplog
):
    """Control: the baseline's entry is rewritten the way the copy is, so only a
    real difference is left, here the list the entry names."""
    _word_list_package_is_installed(monkeypatch)
    for name in ("words.txt", "other.txt"):
        (tmp_path / name).write_text("EXAMPLEWORD\n", encoding="utf-8")
    _tree_baseline_listing(
        tmp_path, [{"path": WORDLIST_FILTER, "file_name": "words.txt"}]
    )
    other = DetectSecretsScanSettings(
        filters_used=[{"path": WORDLIST_FILTER, "file_name": "other.txt"}]
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch, scan_settings=other)

    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, OTHER_FILTER_PARAMETERS) == [WORDLIST_FILTER]


def test_a_file_filter_copied_exactly_from_the_baseline_is_not_named_for_its_spelling(
    tmp_path, monkeypatch, caplog
):
    """A ``file://`` entry is kept by the scan under the path it resolves to, so
    one spelled through a link was named as a filter that does not apply even
    when the operator had copied it exactly."""
    source = tmp_path / "src"
    source.mkdir()
    host = tmp_path / "host"
    host.mkdir()
    (host / "mine.py").write_text(
        "def allow(secret):\n    return False\n", encoding="utf-8"
    )
    alias = tmp_path / "alias-of-host"
    try:
        alias.symlink_to(host, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:  # pragma: no cover - Windows
        pytest.skip(f"symlinks unavailable on this platform: {exc}")
    spelled = f"file://{(alias / 'mine.py').as_posix()}::allow"
    _tree_baseline_listing(source, [{"path": spelled}])
    copied = DetectSecretsScanSettings(filters_used=[{"path": spelled}])

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        scanner = _scanner(
            tmp_path, monkeypatch, scan_settings=copied, source_dir=source
        )

    # The premise: the copy is kept under the path the link resolves to.
    (kept,) = scanner.config.options.scan_settings.filters_used
    resolved = Path(os.path.realpath(host / "mine.py")).as_posix()
    assert kept.path == f"file://{resolved}::allow"
    assert kept.path != spelled
    assert _not_applied_warnings(caplog) == []
    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert SAME_AS_THE_RUN in info


# ---------------------------------------------------------------------------
# The advice fits what differs
# ---------------------------------------------------------------------------


def test_the_advice_to_copy_filters_is_not_given_when_no_filter_differs(
    tmp_path, monkeypatch, caplog
):
    """There is nothing to copy when the baseline's filters all run as listed, so
    a baseline that differs only in a plugin is told what it takes for its
    settings to apply, and is not told to copy its filters."""
    document = _standard_baseline(verification=False)
    for entry in document["plugins_used"]:
        if entry["name"] == "Base64HighEntropyString":
            entry["limit"] = 7.5
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, OTHER_PARAMETERS) == ["Base64HighEntropyString"]
    assert WHAT_APPLIES in warning
    assert "copy the entries" not in warning


def test_the_advice_to_copy_filters_never_names_the_verification_filter(
    tmp_path, monkeypatch, caplog
):
    """A baseline written by ``detect-secrets scan`` also lists an exclusion the
    scan does not apply. The advice to copy filters stays, and the verification
    filter the same baseline lists is left out of it: copying that one would turn
    verification on, which sends each candidate secret to the service that issued
    it, so the text gives ASH's policy for that filter instead.

    Red at a5a3a352: the sentence that holds the advice reads as it did before it
    named the one entry to leave out of the copy. Red at e3ced6bf: it names that
    entry but says it would skip "every file of the baseline's name in the scanned
    tree", where the advice now gives the base name rule and the directory part."""
    document = _standard_baseline()
    document["filters_used"].append(
        {"path": EXCLUDE_VALUE_FILTER, "pattern": ["PLANTED-FILTER-PATTERN"]}
    )
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert sorted(_listed(warning, NOT_APPLIED_FILTERS)) == sorted(
        [VERIFICATION_FILTER, EXCLUDE_VALUE_FILTER]
    )
    assert HOW_TO_KEEP_EXCLUSIONS in warning
    advice = warning[warning.index(HOW_TO_KEEP_EXCLUSIONS) :]
    assert VERIFICATION_FILTER not in advice
    assert NEVER_VERIFIES_FROM_REPOSITORY_FILES in warning
    assert "PLANTED-FILTER-PATTERN" not in warning


def test_the_advice_to_copy_filters_leaves_the_name_filter_out_of_the_copy(
    tmp_path, monkeypatch, caplog
):
    """An updated baseline lists ``is_baseline_file`` naming itself, and the advice
    for keeping its exclusions is to copy the entries of its ``filters_used`` into
    the operator's own ``scan_settings.filters_used``. A copy of that entry is
    handed to the worker as the operator's own and skips every file in the scanned
    tree whose base name is its filename, the repository's own baseline among them
    when the filename is its name, and no file when the filename has a directory
    part. The warning never lists that filter among the ones that differ (the
    baseline file is scanned like any file), so the sentence has to name it as the
    one entry not to copy, and say what it would skip in both of those shapes. It
    is pinned here whole, for a baseline that lists the name filter and two
    exclusions the scan does not run.

    Red at a5a3a352: the sentence says to copy the entries the operator relies on
    and names no entry to leave out. Red at e3ced6bf: the sentence names the entry
    but ends its clause on "every file of the baseline's name in the scanned
    tree", with no base name rule and no word on a filename with a directory
    part."""
    document = _baseline_document()
    document["filters_used"].append(
        {"path": IS_BASELINE_FILE_FILTER, "filename": ".secrets.baseline"}
    )
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    # The premises: two exclusions differ, so the advice is given, and the name
    # filter the baseline lists is not among the filters the warning names.
    assert sorted(_listed(warning, NOT_APPLIED_FILTERS)) == sorted(
        [EXCLUDE_VALUE_FILTER, EXCLUDE_LINE_FILTER]
    )
    assert (
        f"To keep a baseline's exclusions without naming it, {HOW_TO_KEEP_EXCLUSIONS}."
        in warning
    )


def test_the_warning_says_the_default_filters_still_apply_when_none_are_listed(
    tmp_path, monkeypatch, caplog
):
    """A configuration that lists no filter is not one that runs none:
    detect-secrets' default filters still apply, and the text says so instead of
    "with the configuration's own filters" alone."""
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_baseline_document()), encoding="utf-8"
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert WHAT_RUNS in warning
    assert DEFAULT_FILTERS_STILL_APPLY in warning


def test_the_info_line_says_the_default_filters_still_apply_when_none_are_listed(
    tmp_path, monkeypatch, caplog
):
    document = _standard_baseline(verification=False)
    (tmp_path / ".secrets.baseline").write_text(json.dumps(document), encoding="utf-8")

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        _scanner(tmp_path, monkeypatch)

    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert SAME_AS_THE_RUN in info
    assert WHAT_RUNS in info
    assert DEFAULT_FILTERS_STILL_APPLY in info


def _monorepo_exclusion() -> dict:
    """The file-exclusion filter ``detect-secrets scan`` writes into a baseline
    made at the root of a monorepo for the tests of its ``service`` directory."""
    return {"path": SHOULD_EXCLUDE_FILE_FILTER, "pattern": ["^service/tests/"]}


def _monorepo_service(tmp_path: Path) -> tuple[Path, Path]:
    """``repo/service`` is the scanned directory, and its ``.secrets.baseline`` is
    a link to the checkout's own, which ``detect-secrets scan`` wrote from
    ``repo``: its pattern for the tests reads ``^service/tests/``, relative to
    ``repo`` and not to ``repo/service``."""
    checkout = tmp_path / "repo"
    (checkout / ".git").mkdir(parents=True)
    (checkout / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    service = checkout / "service"
    (service / "tests").mkdir(parents=True)
    _tree_baseline_listing(checkout, [_monorepo_exclusion()])
    try:
        (service / ".secrets.baseline").symlink_to(Path("..") / ".secrets.baseline")
    except (OSError, NotImplementedError) as exc:  # pragma: no cover - Windows
        pytest.skip(f"symlinks unavailable on this platform: {exc}")
    return checkout, service


def test_a_baseline_read_from_an_enclosing_checkout_names_that_directory(
    tmp_path, monkeypatch, caplog
):
    """``detect-secrets scan`` writes a baseline from the directory it runs in, so
    a monorepo's shared baseline lists ``^service/tests/``. The scan reads it from
    the checkout's directory, but the patterns of ``scan_settings.filters_used``
    are matched from the scanned directory, so the advice to copy the filter gave
    a pattern that matched nothing and left the tests directory in the scan with
    no message. The warning says where the baseline's patterns are written from,
    and that a copied pattern has to be rewritten."""
    checkout, service = _monorepo_service(tmp_path)

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch, source_dir=service)

    assert scanner._baseline_in_use()
    assert scanner._baseline_entries_trusted() is False
    (warning,) = _not_applied_warnings(caplog)
    where = Path(os.path.realpath(checkout)).as_posix()
    assert _listed(warning, NOT_APPLIED_FILTERS) == [SHOULD_EXCLUDE_FILE_FILTER]
    assert f"{PATTERNS_WRITTEN_RELATIVE_TO}{where}" in warning
    assert REWRITE_RELATIVE_TO_THE_SCANNED_DIRECTORY in warning


@pytest.mark.parametrize(
    "home", [".", ".ash"], ids=["in-the-scanned-directory", "in-its-ash-directory"]
)
def test_a_baseline_read_from_the_scanned_directory_names_no_other_directory(
    tmp_path, monkeypatch, caplog, home
):
    """Control: a baseline in the scanned directory, or in the ``.ash`` directory
    under it, is read from the scanned directory, so its patterns need no
    rewriting and the text names no other directory."""
    directory = tmp_path / home
    directory.mkdir(exist_ok=True)
    exclusion = {"path": SHOULD_EXCLUDE_FILE_FILTER, "pattern": ["^tests/"]}
    _tree_baseline_listing(directory, [exclusion])

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch)

    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, NOT_APPLIED_FILTERS) == [SHOULD_EXCLUDE_FILE_FILTER]
    assert PATTERNS_WRITTEN_RELATIVE_TO not in warning


# ---------------------------------------------------------------------------
# The model of what detect-secrets applies
# ---------------------------------------------------------------------------


def _warm_the_library_caches() -> None:
    """Make what detect-secrets caches on first use before a test replaces part of
    its settings class, so that the stand-in is met by the scanner's comparison
    and not by the library's own first call."""
    from detect_secrets.core.plugins.util import (
        get_mapping_from_secret_type_to_class,
    )
    from detect_secrets.settings import get_settings

    get_settings()
    get_mapping_from_secret_type_to_class()


def _settings_class_that_cannot_be_built(self) -> None:
    raise RuntimeError("the settings class cannot be built")


@pytest.mark.parametrize(
    ("drift", "operator_lists_a_filter"),
    [("attribute-renamed", True), ("constructor-raises", False)],
    ids=["a-renamed-attribute", "a-constructor-that-raises"],
)
def test_a_filter_model_that_cannot_be_read_does_not_stop_the_scanner_or_its_report(
    tmp_path, monkeypatch, caplog, drift, operator_lists_a_filter
):
    """The comparison reads detect-secrets' ``Settings`` class for the filters it
    applies, and a release of the library can rename what is read or change how
    the class is built. That read sits in the report, which runs inside the
    scanner's constructor, and only a library that is absent was guarded: any
    other failure left the constructor, and a scanner that cannot be built is
    left out of the run, for every tree that has a baseline. The scanner is built
    and the warning is logged, naming what the baseline lists against the filters
    the configuration lists, as it does for a library that is absent. Which part
    of the class is read depends on whether the configuration lists a filter, so
    each failure is paired with the case that reaches it."""
    from detect_secrets.settings import Settings

    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_baseline_document()), encoding="utf-8"
    )
    listed = [DetectSecretsScanSettingsFiltersUsed(path=SEQUENTIAL_FILTER)]
    own = DetectSecretsScanSettings(
        filters_used=listed if operator_lists_a_filter else []
    )
    _warm_the_library_caches()
    if drift == "attribute-renamed":
        monkeypatch.delattr(Settings, "DEFAULT_FILTERS")
    else:
        monkeypatch.setattr(Settings, "__init__", _settings_class_that_cannot_be_built)

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(tmp_path, monkeypatch, scan_settings=own)

    assert scanner._baseline_in_use()
    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, OTHER_PARAMETERS) == ["Base64HighEntropyString"]
    assert sorted(_listed(warning, NOT_APPLIED_FILTERS)) == sorted(
        [EXCLUDE_VALUE_FILTER, EXCLUDE_LINE_FILTER]
    )


LIBRARY_SETTINGS = [
    pytest.param(
        {
            "plugins_used": [
                {"name": "AWSKeyDetector"},
                {"name": "Base64HighEntropyString", "limit": 5.0},
            ],
        },
        id="no-filter-listed",
    ),
    pytest.param(
        {
            "plugins_used": [
                {"name": "KeywordDetector", "keyword_exclude": "example"},
            ],
            "filters_used": [
                {"path": SEQUENTIAL_FILTER},
                {"path": EXCLUDE_VALUE_FILTER, "pattern": ["^abc"]},
            ],
        },
        id="filters-listed",
    ),
    pytest.param(
        {
            "plugins_used": [
                {"name": "Base64HighEntropyString", "limit": 3.0},
                {"name": "Base64HighEntropyString", "limit": 6.0},
            ],
            "filters_used": [
                {"path": EXCLUDE_VALUE_FILTER, "pattern": ["^first"]},
                {"path": EXCLUDE_VALUE_FILTER, "pattern": ["^second"]},
            ],
        },
        id="a-name-and-a-path-listed-twice",
    ),
]


@pytest.mark.parametrize("settings", LIBRARY_SETTINGS)
def test_the_model_of_the_applied_settings_is_what_detect_secrets_applies(settings):
    """The comparison models what detect-secrets runs: the filters it keeps
    (``_applied_filters``) and the plugins it initializes with their parameters,
    so a baseline's entry is named only when the library would run it
    differently. The worker hands its settings to ``transient_settings``; each
    sample is applied through it here, and what the library holds is compared
    with what the model says. A release of detect-secrets that changes the rules
    of ``configure_filters`` or ``configure_plugins`` (which filters survive a
    list, which entry of a repeated name wins, what a plugin's parameters default
    to) turns the model's drift into this failure and not into a warning that is
    wrong about what runs. New coverage: the model was never compared with the
    library."""
    from detect_secrets.settings import get_plugins, get_settings, transient_settings

    scan_settings = DetectSecretsScanSettings(**settings)

    with transient_settings(settings):
        library_filters = {
            path: {key: value for key, value in config.items() if key != "path"}
            for path, config in get_settings().filters.items()
        }
        serialized = [plugin.json() for plugin in get_plugins()]
    library_plugins = {
        entry["name"]: {key: value for key, value in entry.items() if key != "name"}
        for entry in serialized
    }

    modeled_filters = DetectSecretsScanner._applied_filters(scan_settings.filters_used)
    defaults = DetectSecretsScanner._plugin_default_parameters()
    modeled_plugins = {
        item.name: DetectSecretsScanner._effective_plugin_parameters(
            defaults, item.name, item.model_dump(exclude_none=True)
        )
        for item in scan_settings.plugins_used
    }

    assert modeled_filters == library_filters
    assert modeled_plugins == library_plugins


# ---------------------------------------------------------------------------
# What the report reads from the filesystem
# ---------------------------------------------------------------------------


def _scanner_with_config_set_up(
    tmp_path,
    monkeypatch,
    set_up,
    *,
    scan_settings: DetectSecretsScanSettings | None = None,
    source_dir: Path | None = None,
):
    """Like ``_scanner``, with *set_up* called on the context's config before the
    scanner is built: a record that resolving a configuration leaves on it, or
    the file it was read from."""
    monkeypatch.chdir(tmp_path)
    context = PluginContext(
        source_dir=source_dir or tmp_path,
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    set_up(context.config)
    values: dict = {}
    if scan_settings is not None:
        values["scan_settings"] = scan_settings
    return DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(**values)
        ),
    )


def test_a_tree_baselines_filters_are_compared_as_written_and_never_resolved(
    tmp_path, monkeypatch
):
    """The repository chooses a tree baseline's entries, and the report that
    compares them with what the scan runs is built in the scanner's constructor.
    Resolving an entry's path there (``os.path.realpath``, through
    ``resolved_path``) reads the filesystem at a place the repository named: a
    network share, or one file for each of as many entries as the baseline
    lists. An untrusted entry is refused before its ``file_name`` is read or
    resolved, so the comparison must not do it either. ``.invalid`` is a
    reserved name that never resolves."""
    from automated_security_helper.config import path_trust

    share_file = "//example.invalid/share/x.py"
    entries = [
        {"path": WORDLIST_FILTER, "file_name": r"\\example.invalid\share\words.txt"},
        {"path": f"file://{share_file}::allow"},
        *(
            {"path": WORDLIST_FILTER, "file_name": name}
            for name in [f"words-{i}.txt" for i in range(5000)]
        ),
    ]
    _tree_baseline_listing(tmp_path, entries)
    recorded: list[tuple] = []
    resolve = path_trust.resolved_path

    def recorder(*arguments, **keywords):
        recorded.append((*arguments, *keywords.values()))
        return resolve(*arguments, **keywords)

    monkeypatch.setattr(path_trust, "resolved_path", recorder)
    if hasattr(scanner_module, "resolved_path"):
        monkeypatch.setattr(scanner_module, "resolved_path", recorder)

    scanner = _scanner(tmp_path, monkeypatch)

    assert isinstance(scanner, DetectSecretsScanner)
    assert scanner._baseline_in_use()
    # Control: the recorder is on the path the scanner calls, since the baseline
    # file's own location is resolved through it.
    assert recorded
    seen = [str(argument) for call in recorded for argument in call]
    assert not [text for text in seen if "example.invalid" in text]
    assert not [text for text in seen if Path(text).name.startswith("words-")]


# ---------------------------------------------------------------------------
# A trusted baseline, and what the text says of the plugin list
# ---------------------------------------------------------------------------


def test_a_trusted_baseline_is_not_reported_when_the_options_are_processed_again(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """The operator's own baseline loads its plugins and filters on the first
    pass, so nothing is said of it. A second pass over the same settings meets
    a plugin list that first pass filled and used to read it as the operator's
    own, pinned list: the baseline it had just applied was reported as not
    applied, at INFO when everything matched. Whether the operator pinned
    plugins is decided from what the operator wrote, before anything fills the
    list."""
    named = tmp_path_factory.mktemp("operator") / "shared.baseline"
    named.write_text(json.dumps(_baseline_document()), encoding="utf-8")

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        scanner = _scanner(tmp_path, monkeypatch, baseline_file=str(named))
        scanner._process_config_options()

    assert scanner._baseline_entries_trusted()
    assert _plugin_names(scanner) == {"KeywordDetector", "Base64HighEntropyString"}
    assert _not_applied_messages(caplog, logging.WARNING) == []
    assert _not_applied_messages(caplog, logging.INFO) == []


def test_the_text_does_not_call_a_plugin_list_the_operator_did_not_write_theirs(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """A configuration read from the repository's own files can supply
    ``plugins_used`` while the operator's own settings still name the baseline,
    so the baseline stays the operator's. The text then blamed "the operator's
    own plugin list" for a list the repository wrote. It says "the
    configuration's plugin list" unless the operator wrote the plugins."""
    from automated_security_helper.config import operator_only_options

    named = tmp_path_factory.mktemp("operator") / "shared.baseline"
    named.write_text(json.dumps(_baseline_document()), encoding="utf-8")
    judged = operator_only_options.operator_wrote_value

    def not_the_operators_plugins(
        config, plugin_type, plugin_name, option_keys, value, **keywords
    ):
        if tuple(option_keys[:3]) == ("options", "scan_settings", "plugins_used"):
            return False
        return judged(config, plugin_type, plugin_name, option_keys, value, **keywords)

    monkeypatch.setattr(
        operator_only_options, "operator_wrote_value", not_the_operators_plugins
    )
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch, baseline_file=str(named), scan_settings=pinned)

    (warning,) = _not_applied_warnings(caplog)
    assert (
        "its plugins and filters were not applied: the configuration's plugin "
        "list (scan_settings.plugins_used) took precedence"
    ) in warning
    assert "the operator's own plugin list" not in warning


# ---------------------------------------------------------------------------
# The advice for a copied pattern follows where the copy is matched
# ---------------------------------------------------------------------------

# What the text says of a pattern that a configuration file in the repository lists.
REPOSITORY_CONFIG_PATTERNS_ARE_MATCHED_AT = (
    "A pattern that a configuration file in the repository lists is matched "
    "relative to "
)
# What the text says of such a pattern when the operator's own settings name it
# too: it is the operator's then, and is matched from the scanned directory.
UNLESS_THE_OPERATOR_NAMES_IT_TOO = (
    "unless your own settings name the same pattern: it is then yours, and is "
    "matched relative to the scanned directory"
)


def _config_read_from_the_repository(config) -> None:
    """The record ``resolve_config`` leaves on a configuration that was also read
    from files the scanned repository controls."""
    from automated_security_helper.config.secret_verification_trust import (
        UntrustedDetectSecretsSettings,
    )

    config._untrusted_detect_secrets_settings = UntrustedDetectSecretsSettings(
        reason="the configuration was read from the scanned repository"
    )


def test_a_pattern_rewritten_for_the_scanned_directory_is_no_difference(
    tmp_path, monkeypatch, caplog
):
    """The operator's patterns are matched from the scanned directory, so the
    copy of ``^service/tests/`` that works there is ``^tests/``. The comparison
    read the baseline's pattern as written, so an operator who rewrote it as the
    advice says got a warning on every scan that no rewrite could clear, while
    the exact copy, which matches nothing, got an INFO line. The baseline's
    patterns are compared as they read from the scanned directory."""
    _, service = _monorepo_service(tmp_path)
    rewritten = DetectSecretsScanSettings(
        filters_used=[{"path": SHOULD_EXCLUDE_FILE_FILTER, "pattern": ["^tests/"]}]
    )

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        _scanner(tmp_path, monkeypatch, scan_settings=rewritten, source_dir=service)

    assert _not_applied_warnings(caplog) == []
    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert SAME_AS_THE_RUN in info
    assert REWRITE_RELATIVE_TO_THE_SCANNED_DIRECTORY not in info


def test_a_pattern_copied_as_it_is_into_the_operators_settings_is_named(
    tmp_path, monkeypatch, caplog
):
    """The other half of the same comparison: ``^service/tests/`` copied as it is
    into the operator's own ``scan_settings.filters_used`` is tested against
    ``tests/fixture.py`` and matches nothing, so the filter is named as one that
    runs with other parameters, at WARNING, with the advice to rewrite it."""
    checkout, service = _monorepo_service(tmp_path)
    copied = DetectSecretsScanSettings(filters_used=[_monorepo_exclusion()])

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch, scan_settings=copied, source_dir=service)

    (warning,) = _not_applied_warnings(caplog)
    where = Path(os.path.realpath(checkout)).as_posix()
    assert _listed(warning, OTHER_FILTER_PARAMETERS) == [SHOULD_EXCLUDE_FILE_FILTER]
    assert f"{PATTERNS_WRITTEN_RELATIVE_TO}{where}" in warning
    assert REWRITE_RELATIVE_TO_THE_SCANNED_DIRECTORY in warning


def test_a_pattern_the_repositorys_config_lists_as_the_baseline_does_is_no_difference(
    tmp_path, monkeypatch, caplog
):
    """When the configuration was also read from the repository's files, a
    pattern the operator's own configuration does not name is matched at the
    baseline's directory, like the baseline's own (``_exclude_patterns_by_author``).
    A team that copies the entry into the repository's ``.ash.yaml`` as it is
    has a copy that works, and the text told it to rewrite the pattern."""
    _, service = _monorepo_service(tmp_path)
    listed = DetectSecretsScanSettings(filters_used=[_monorepo_exclusion()])

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        _scanner_with_config_set_up(
            tmp_path,
            monkeypatch,
            _config_read_from_the_repository,
            scan_settings=listed,
            source_dir=service,
        )

    assert _not_applied_warnings(caplog) == []
    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert SAME_AS_THE_RUN in info
    assert REWRITE_RELATIVE_TO_THE_SCANNED_DIRECTORY not in info


def test_a_pattern_rewritten_in_the_repositorys_config_is_named_with_its_rule(
    tmp_path, monkeypatch, caplog
):
    """The same repository config with the pattern rewritten for the scanned
    directory, as the advice for the operator's own settings says: matched at the
    baseline's directory, ``^tests/`` matches nothing there. The filter is named,
    and the text says where a pattern of the repository's configuration is
    matched, and that a pattern the operator's own settings name too is the
    operator's and is matched from the scanned directory
    (``_exclude_filters_by_author``).

    Red at a5a3a352: the text says where the repository's patterns are matched
    and names no exception for a pattern the operator's own settings name too."""
    checkout, service = _monorepo_service(tmp_path)
    listed = DetectSecretsScanSettings(
        filters_used=[{"path": SHOULD_EXCLUDE_FILE_FILTER, "pattern": ["^tests/"]}]
    )

    with caplog.at_level(logging.WARNING):
        _scanner_with_config_set_up(
            tmp_path,
            monkeypatch,
            _config_read_from_the_repository,
            scan_settings=listed,
            source_dir=service,
        )

    (warning,) = _not_applied_warnings(caplog)
    where = Path(os.path.realpath(checkout)).as_posix()
    assert _listed(warning, OTHER_FILTER_PARAMETERS) == [SHOULD_EXCLUDE_FILE_FILTER]
    assert f"{REPOSITORY_CONFIG_PATTERNS_ARE_MATCHED_AT}{where}" in warning
    assert UNLESS_THE_OPERATOR_NAMES_IT_TOO in warning


# ---------------------------------------------------------------------------
# The advice for the operator's own baseline
# ---------------------------------------------------------------------------

# What the text says of the verification filter of the operator's own baseline when
# the plugin list took precedence, so the filter was not loaded with the rest.
VERIFICATION_NOT_LOADED_EITHER = (
    "The baseline's verification filter was not loaded either"
)
HOW_TO_KEEP_VERIFICATION = (
    "name the verification filter in scan_settings.filters_used of your own settings"
)
# What the text says of the default filters when it tells the operator to name the
# verification filter: naming it lists a filter, and listing any filter drops
# detect-secrets' default filters unless they are listed too.
DEFAULT_FILTERS_DROPPED_WHEN_ONE_IS_LISTED = (
    "once any filter is listed there, detect-secrets' default filters no longer "
    "apply unless you list them too"
)
# The whole verification sentence for the operator of a pinned plugin list, in the
# two parts the scan builds it around the default filters it names
# (``_default_filter_paths``): everything before the list, and everything after
# it. The sentence is the same whatever the baseline lists of the default filters,
# and never says to copy the baseline's whole filters_used: that list holds the
# is_baseline_file entry ``detect-secrets scan --baseline`` writes, which skips
# every file of its name in the scanned tree once it is in the operator's own
# settings.
VERIFICATION_ADVICE_BEFORE_THE_DEFAULTS = (
    "The baseline's verification filter was not loaded either. To verify "
    "candidates with the configured plugins, name the verification filter in "
    "scan_settings.filters_used of your own settings; once any filter is listed "
    "there, detect-secrets' default filters no longer apply unless you list them "
    "too: "
)
VERIFICATION_ADVICE_AFTER_THE_DEFAULTS = (
    ". Verification runs only online, and it sends each candidate secret to the "
    "service that issued it."
)
# What the sentence said before it named the default filters, in its two clauses:
# copy the baseline's whole filters_used. No sentence says either now.
WHOLE_FILTERS_USED_KEEPS_THEM = "copying the baseline's whole filters_used keeps them"
LIST_THE_DEFAULTS_TOO = "when you copy its filters_used, list the default filters too"
# What the text says of a word list the baseline names with a relative name.
NAME_THE_WORD_LIST_BY_ITS_ABSOLUTE_PATH = (
    "name the word list there by its absolute path, "
)


def _default_filter_paths() -> list[str]:
    """The default filters detect-secrets runs while none is listed, less its two
    always-on ones, by path and sorted: the filters an operator who lists any
    filter has to list too to keep them. Read from the library, so a release that
    changes its defaults changes the expected text with it; the asserts are the
    controls that the set is the defaults and nothing else."""
    from detect_secrets.settings import Settings

    paths = sorted(set(Settings().filters) - set(Settings.DEFAULT_FILTERS))
    assert SEQUENTIAL_FILTER in paths
    assert VERIFICATION_FILTER not in paths
    assert IS_BASELINE_FILE_FILTER not in paths
    return paths


def _with_the_name_filter(filters: list[dict]) -> list[dict]:
    """*filters* and the entry ``detect-secrets scan --baseline`` adds to the
    baseline it updates: ``is_baseline_file``, naming the baseline file."""
    return [
        *filters,
        {"path": IS_BASELINE_FILE_FILTER, "filename": ".secrets.baseline"},
    ]


def test_the_pinned_operators_baseline_says_how_to_keep_its_verification_filter(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """The baseline is the operator's own and sits outside the tree, and its
    verification filter was left out only because the plugin list took
    precedence. The sentence that said ASH never verifies from a repository's own
    files told the wrong rule for it, and contradicted the message that
    ``_apply_settings_trust`` gives for the same filter. The text says the filter
    was not loaded either, and how to keep it."""
    named = tmp_path_factory.mktemp("operator") / "shared.baseline"
    named.write_text(json.dumps(_standard_baseline()), encoding="utf-8")
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(
            tmp_path, monkeypatch, baseline_file=str(named), scan_settings=pinned
        )

    assert scanner._baseline_entries_trusted()
    (warning,) = _not_applied_warnings(caplog)
    assert PLUGIN_LIST_TOOK_PRECEDENCE in warning
    assert _listed(warning, NOT_APPLIED_FILTERS) == [VERIFICATION_FILTER]
    assert VERIFICATION_NOT_LOADED_EITHER in warning
    assert HOW_TO_KEEP_VERIFICATION in warning
    assert NEVER_VERIFIES_FROM_REPOSITORY_FILES not in warning


def test_the_pinned_verification_advice_carries_the_default_filters_caveat(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """Naming the verification filter in ``scan_settings.filters_used`` lists a
    filter, and listing any filter there drops detect-secrets' default filters
    unless they are listed too. The caveat sat only on the advice to copy an
    exclusion, which is not given when the verification filter is the one
    difference, so an operator with no filters of their own who followed this
    advice lost the heuristic defaults unwarned. The advice says so, and names the
    default filters to list.

    Red at 5349d369: the sentence carries no such caveat. Red at 10eacc7b: the
    sentence says that copying the baseline's whole ``filters_used`` keeps them,
    and names no filter."""
    named = tmp_path_factory.mktemp("operator") / "shared.baseline"
    named.write_text(json.dumps(_standard_baseline()), encoding="utf-8")
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch, baseline_file=str(named), scan_settings=pinned)

    (warning,) = _not_applied_warnings(caplog)
    # The premise: the verification filter is the only filter that differs, so the
    # advice to copy an exclusion, which carries the caveat otherwise, is absent.
    assert _listed(warning, NOT_APPLIED_FILTERS) == [VERIFICATION_FILTER]
    assert HOW_TO_KEEP_EXCLUSIONS not in warning
    assert HOW_TO_KEEP_VERIFICATION in warning
    advice = warning[warning.index(HOW_TO_KEEP_VERIFICATION) :]
    assert DEFAULT_FILTERS_DROPPED_WHEN_ONE_IS_LISTED in advice
    defaults = ", ".join(_default_filter_paths())
    assert f"{DEFAULT_FILTERS_DROPPED_WHEN_ONE_IS_LISTED}: {defaults}. " in advice
    assert WHOLE_FILTERS_USED_KEEPS_THEM not in advice


def test_a_repositorys_verification_filter_gets_the_policy_and_no_copy_advice(
    tmp_path, monkeypatch, caplog
):
    """Control for the caveat above: it belongs to the advice for the operator's own
    baseline, whose plugin list took precedence. The tree's own baseline lists the
    same verification filter, and the text gives ASH's policy for it: no advice to
    name the filter, and no caveat about the default filters, since nothing there
    asks the operator to list a filter.

    Control: green at 5349d369. The policy sentence is also asserted at
    ``test_a_default_baseline_is_named_only_for_its_verification_filter``, which
    does not assert that the naming advice is absent."""
    (tmp_path / ".secrets.baseline").write_text(
        json.dumps(_standard_baseline()), encoding="utf-8"
    )

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        _scanner(tmp_path, monkeypatch)

    assert _not_applied_warnings(caplog) == []
    (info,) = _not_applied_messages(caplog, logging.INFO)
    assert _listed(info, NOT_APPLIED_FILTERS) == [VERIFICATION_FILTER]
    assert NEVER_VERIFIES_FROM_REPOSITORY_FILES in info
    assert HOW_TO_KEEP_VERIFICATION not in info
    assert DEFAULT_FILTERS_DROPPED_WHEN_ONE_IS_LISTED not in info
    assert WHOLE_FILTERS_USED_KEEPS_THEM not in info


def test_the_verification_advice_tells_an_uncovering_baseline_to_list_the_defaults(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """The advice to name the verification filter does not depend on what the
    baseline lists of detect-secrets' default filters. The scan applies every
    default filter while ``scan_settings`` lists none, and an operator who names the
    verification filter keeps only the ones they list, so the advice names them all.
    This baseline lists the verification filter and one default filter (which runs,
    so it stays out of the group of filters that do not apply), and the advice is
    the one for a baseline that lists them all: it does not promise that a copy of
    the baseline's ``filters_used`` keeps the defaults, and it does not tell the
    operator to copy it.

    Red at 4e0fef0b: the clause that promises the copy keeps them is the same for
    every baseline. Red at 10eacc7b: the sentence tells the operator to copy the
    baseline's ``filters_used`` and to list the default filters too, and names
    none."""
    named = tmp_path_factory.mktemp("operator") / "shared.baseline"
    document = _standard_baseline()
    document["filters_used"] = [
        {"path": VERIFICATION_FILTER, "min_level": 2},
        {"path": SEQUENTIAL_FILTER},
    ]
    named.write_text(json.dumps(document), encoding="utf-8")
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.WARNING):
        _scanner(tmp_path, monkeypatch, baseline_file=str(named), scan_settings=pinned)

    (warning,) = _not_applied_warnings(caplog)
    # The premises: the verification filter is the only filter that does not apply,
    # so the advice to copy an exclusion is absent and the pinned verification
    # advice is the one given.
    assert _listed(warning, NOT_APPLIED_FILTERS) == [VERIFICATION_FILTER]
    assert HOW_TO_KEEP_EXCLUSIONS not in warning
    assert HOW_TO_KEEP_VERIFICATION in warning
    advice = warning[warning.index(HOW_TO_KEEP_VERIFICATION) :]
    assert DEFAULT_FILTERS_DROPPED_WHEN_ONE_IS_LISTED in advice
    assert WHOLE_FILTERS_USED_KEEPS_THEM not in advice
    assert LIST_THE_DEFAULTS_TOO not in advice
    defaults = ", ".join(_default_filter_paths())
    assert f"{DEFAULT_FILTERS_DROPPED_WHEN_ONE_IS_LISTED}: {defaults}. " in advice


@pytest.mark.parametrize(
    "listed",
    [
        pytest.param(None, id="a-baseline-that-lists-the-running-defaults"),
        pytest.param([SEQUENTIAL_FILTER], id="a-baseline-that-lists-one-of-them"),
    ],
)
def test_an_updated_baselines_verification_advice_names_the_defaults_to_list(
    tmp_path, tmp_path_factory, monkeypatch, caplog, listed
):
    """An updated baseline lists the default filters, the verification filter and
    ``is_baseline_file`` naming ``.secrets.baseline``, and the operator's plugin
    list took precedence over it. The sentence for the verification filter is
    pinned here whole: it says to name the verification filter, names every default
    filter to list (sorted by path), the same whatever the baseline lists of them,
    and says nothing of copying the baseline's ``filters_used``. A copy of that list into the operator's own settings carries
    the ``is_baseline_file`` entry, which the scan hands the worker as the
    operator's own and which then skips every file of that name in the scanned
    tree.

    Red at 10eacc7b: for a baseline that lists the running defaults the sentence
    says that copying the baseline's whole ``filters_used`` keeps them, and for one
    that lists one of them it says to list the default filters too when the
    operator copies its ``filters_used``; it names no filter either way."""
    named = tmp_path_factory.mktemp("operator") / "shared.baseline"
    document = _standard_baseline()
    document["filters_used"] = _with_the_name_filter(
        document["filters_used"]
        if listed is None
        else [
            {"path": VERIFICATION_FILTER, "min_level": 2},
            *({"path": path} for path in listed),
        ]
    )
    named.write_text(json.dumps(document), encoding="utf-8")
    pinned = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")]
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(
            tmp_path, monkeypatch, baseline_file=str(named), scan_settings=pinned
        )

    # The premises: the baseline is the operator's and lists the name filter, which
    # the report never names, and the verification filter is the one filter that
    # does not apply, so no advice to copy an exclusion comes before the sentence.
    assert scanner._baseline_entries_trusted()
    assert document["filters_used"][-1]["path"] == IS_BASELINE_FILE_FILTER
    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, NOT_APPLIED_FILTERS) == [VERIFICATION_FILTER]
    assert HOW_TO_KEEP_EXCLUSIONS not in warning
    assert VERIFICATION_NOT_LOADED_EITHER in warning
    # The sentence is the last of the warning: nothing else is advised for this
    # baseline, so the text from its opening on is the sentence, whole.
    advice = warning[warning.index(VERIFICATION_NOT_LOADED_EITHER) :]
    assert advice == (
        VERIFICATION_ADVICE_BEFORE_THE_DEFAULTS
        + ", ".join(_default_filter_paths())
        + VERIFICATION_ADVICE_AFTER_THE_DEFAULTS
    )
    assert IS_BASELINE_FILE_FILTER not in advice


def test_a_word_list_copy_is_told_to_name_the_file_by_its_absolute_path(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """A relative word list name is read from the directory of the file that
    names it: the baseline's for the baseline's entry, the config file's for the
    operator's copy. With the operator's config outside the checkout (which is
    what makes it the operator's) a copy that keeps ``words.txt`` reads another
    file, and the warning kept naming the filter and saying to copy the entries,
    without saying the name has to be absolute."""
    _word_list_package_is_installed(monkeypatch)
    (tmp_path / "words.txt").write_text("EXAMPLEWORD\n", encoding="utf-8")
    elsewhere = tmp_path_factory.mktemp("operator-config")
    (elsewhere / "words.txt").write_text("OTHERWORD\n", encoding="utf-8")
    entry = {"path": WORDLIST_FILTER, "file_name": "words.txt"}
    _tree_baseline_listing(tmp_path, [entry])
    copied = DetectSecretsScanSettings(filters_used=[entry])

    def read_from_elsewhere(config) -> None:
        config._loaded_from = elsewhere / "ash.yaml"

    with caplog.at_level(logging.WARNING):
        scanner = _scanner_with_config_set_up(
            tmp_path, monkeypatch, read_from_elsewhere, scan_settings=copied
        )

    # The premise: the copy names the config directory's list, not the baseline's.
    (kept,) = scanner.config.options.scan_settings.filters_used
    assert kept.file_name == Path(os.path.realpath(elsewhere / "words.txt")).as_posix()
    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, OTHER_FILTER_PARAMETERS) == [WORDLIST_FILTER]
    absolute = (Path(os.path.realpath(tmp_path)) / "words.txt").as_posix()
    assert f"{NAME_THE_WORD_LIST_BY_ITS_ABSOLUTE_PATH}{absolute}" in warning


def test_no_word_list_name_is_printed_for_a_list_the_operator_did_not_copy(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """The sentence that tells the operator to name a word list by its absolute
    path is for a copy that keeps the baseline's relative name, which then reads
    another file from the config file's directory. A copy that names a list of its
    own (here an absolute path in the operator's config directory) reads no such
    file, and the baseline's name is not printed for a file the scan never opens.
    The sentence was given whenever any parameter of the word list filter differed.

    Red at 5349d369: the sentence is printed, with the baseline's name and the
    path that name has in the baseline's directory. The documented case, where
    the copy keeps the name, is
    ``test_a_word_list_copy_is_told_to_name_the_file_by_its_absolute_path``."""
    _word_list_package_is_installed(monkeypatch)
    (tmp_path / "words.txt").write_text("EXAMPLEWORD\n", encoding="utf-8")
    elsewhere = tmp_path_factory.mktemp("operator-config")
    own = elsewhere / "own.txt"
    own.write_text("OTHERWORD\n", encoding="utf-8")
    _tree_baseline_listing(
        tmp_path, [{"path": WORDLIST_FILTER, "file_name": "words.txt"}]
    )
    copied = DetectSecretsScanSettings(
        filters_used=[{"path": WORDLIST_FILTER, "file_name": own.as_posix()}]
    )

    def read_from_elsewhere(config) -> None:
        config._loaded_from = elsewhere / "ash.yaml"

    with caplog.at_level(logging.WARNING):
        scanner = _scanner_with_config_set_up(
            tmp_path, monkeypatch, read_from_elsewhere, scan_settings=copied
        )

    # The premises: the copy is kept, naming its own list, and it runs with other
    # parameters than the baseline's entry does.
    (kept,) = scanner.config.options.scan_settings.filters_used
    assert kept.file_name == Path(os.path.realpath(own)).as_posix()
    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, OTHER_FILTER_PARAMETERS) == [WORDLIST_FILTER]
    baseline_anchored = (Path(os.path.realpath(tmp_path)) / "words.txt").as_posix()
    assert NAME_THE_WORD_LIST_BY_ITS_ABSOLUTE_PATH not in warning
    assert baseline_anchored not in warning
    assert "words.txt" not in warning


def test_a_word_list_copy_spelled_another_way_is_told_to_name_it_absolutely(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """``./words.txt`` and ``words.txt`` are one file name, so a copy that writes
    ``./words.txt`` keeps the baseline's relative name as much as one that copies
    it as it is: read from the config file's directory it is another file than the
    baseline's, and the warning tells the operator to name it by its absolute path.
    The two names were compared as text, so the sentence the plain spelling gets
    was lost for this one.

    Red at 10eacc7b: the warning names the filter and gives no sentence for the
    word list."""
    _word_list_package_is_installed(monkeypatch)
    (tmp_path / "words.txt").write_text("EXAMPLEWORD\n", encoding="utf-8")
    elsewhere = tmp_path_factory.mktemp("operator-config")
    (elsewhere / "words.txt").write_text("OTHERWORD\n", encoding="utf-8")
    _tree_baseline_listing(
        tmp_path, [{"path": WORDLIST_FILTER, "file_name": "words.txt"}]
    )
    copied = DetectSecretsScanSettings(
        filters_used=[{"path": WORDLIST_FILTER, "file_name": "./words.txt"}]
    )

    def read_from_elsewhere(config) -> None:
        config._loaded_from = elsewhere / "ash.yaml"

    with caplog.at_level(logging.WARNING):
        scanner = _scanner_with_config_set_up(
            tmp_path, monkeypatch, read_from_elsewhere, scan_settings=copied
        )

    # The premise: the copy names the config directory's list, not the baseline's.
    (kept,) = scanner.config.options.scan_settings.filters_used
    assert kept.file_name == Path(os.path.realpath(elsewhere / "words.txt")).as_posix()
    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, OTHER_FILTER_PARAMETERS) == [WORDLIST_FILTER]
    absolute = (Path(os.path.realpath(tmp_path)) / "words.txt").as_posix()
    assert f"{NAME_THE_WORD_LIST_BY_ITS_ABSOLUTE_PATH}{absolute}" in warning


def test_a_word_list_copy_in_a_directory_of_its_own_is_not_told_the_baselines_name(
    tmp_path, tmp_path_factory, monkeypatch, caplog
):
    """Control for the cell above: ``sub/words.txt`` ends in the baseline's file
    name but is another file, and the two names read differently once each is
    normalized (``sub/words.txt`` against ``words.txt``), so the copy has no
    sentence and the baseline's name is not printed for a file the scan never
    opens. It fails a comparison that took the name's last part.

    Control: green at 10eacc7b and after."""
    _word_list_package_is_installed(monkeypatch)
    (tmp_path / "words.txt").write_text("EXAMPLEWORD\n", encoding="utf-8")
    elsewhere = tmp_path_factory.mktemp("operator-config")
    (elsewhere / "sub").mkdir()
    (elsewhere / "sub" / "words.txt").write_text("OTHERWORD\n", encoding="utf-8")
    _tree_baseline_listing(
        tmp_path, [{"path": WORDLIST_FILTER, "file_name": "words.txt"}]
    )
    copied = DetectSecretsScanSettings(
        filters_used=[{"path": WORDLIST_FILTER, "file_name": "sub/words.txt"}]
    )

    def read_from_elsewhere(config) -> None:
        config._loaded_from = elsewhere / "ash.yaml"

    with caplog.at_level(logging.WARNING):
        scanner = _scanner_with_config_set_up(
            tmp_path, monkeypatch, read_from_elsewhere, scan_settings=copied
        )

    # The premises: the copy is kept, naming the list in its own directory, and it
    # runs with other parameters than the baseline's entry does.
    (kept,) = scanner.config.options.scan_settings.filters_used
    assert (
        kept.file_name
        == Path(os.path.realpath(elsewhere / "sub" / "words.txt")).as_posix()
    )
    (warning,) = _not_applied_warnings(caplog)
    assert _listed(warning, OTHER_FILTER_PARAMETERS) == [WORDLIST_FILTER]
    assert NAME_THE_WORD_LIST_BY_ITS_ABSOLUTE_PATH not in warning
    assert "words.txt" not in warning
