"""Two passes of ``_process_config_options`` over the same settings give the same
effective settings and records.

The pass rewrites ``scan_settings.plugins_used`` and ``filters_used`` in place: it
merges the operator-named baseline's entries in beside the configuration's own,
rewrites a ``file://`` path to the path it resolves to, drops what it refuses, and
fills in the default plugins when none are named. It runs from the constructor,
again when the base's config swap changes the config's dump (``_pre_scan``), and
tests call it a second time on the same instance. A second pass that started from
the lists the first one left read the baseline's merged entries as the
configuration's own, so:

* verification flipped off under a repository's configuration, because the
  baseline's verification filter read as a config entry the operator does not name;
* a baseline word list that the operator's entry for the same path had beaten, and
  whose own file was then missing, was added back, kept and applied;
* an entry the pass refuses was warned about again on every pass;
* the as-written record held the baseline's merged entries as the operator's;
* a ``file://`` entry whose resolved path differs from its text was merged once
  more per pass.

Each cell builds the scanner, which runs the first pass, runs a second pass over the
same settings, and compares the two.

A caller can also change one of the two lists between passes (a library caller edits
the settings in place), and a pass can fail to start from the configuration it
recorded. Each list is judged on its own: a list nobody touched starts again from the
recorded configuration, and a list that was changed is rebuilt from the entries still
in it, telling the configuration's from the ones the pass itself merged or filled in.
The cells that follow the ones above add one entry to one list and run the pass again,
or break the restore. Before that was done:

* a filter added after a pass made the next pass take both lists as the
  configuration, so the plugins the baseline had filled in read as the operator's own
  list, the baseline's settings stopped applying, and the as-written record took the
  baseline's merged filters;
* a plugin added after a pass kept the filled-in plugins beside it as named ones, and
  the as-written record took the whole derived filter list;
* a restore that failed took the lists the last pass derived as the configuration, and
  every later pass kept that answer;
* a dump that cannot be deep-copied raised out of the pass instead of failing the
  restore;
* a pass that followed one that raised midway took its half-derived lists as the
  configuration;
* two entries refused for the same reason logged one warning between them, because the
  refusal's text names the setting and not the value;
* a refusal was remembered by its text alone, so the same text at a higher level read
  as a line already logged (the key is tested on its own, for its level, its entry and
  a mapping entry's key order, because no pass logs one note at INFO and then at
  WARNING).
"""

from __future__ import annotations

import copy
import json
import logging
import os
import types
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.config.secret_verification_trust import (
    UntrustedDetectSecretsSettings,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    detect_secrets_scanner as module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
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

VERIFICATION_FILTER = (
    "detect_secrets.filters.common.is_ignored_due_to_verification_policies"
)
# The heuristic filter the baseline lists, and a different one the configuration lists.
BASELINE_FILTER = "detect_secrets.filters.heuristic.is_sequential_string"
CONFIG_FILTER = "detect_secrets.filters.heuristic.is_likely_id_string"
EXCLUDE_VALUE_FILTER = "detect_secrets.filters.regex.should_exclude_secret"
EXCLUDE_LINE_FILTER = "detect_secrets.filters.regex.should_exclude_line"
RELATIVE_FILE_REFUSAL = "a file:// path must be absolute"
# A heuristic filter a caller adds to the configuration after a pass, and a plugin the
# baseline does not list.
X_FILTER = "detect_secrets.filters.heuristic.is_potential_uuid"
ADDED_PLUGIN = "Base64HighEntropyString"
# A fragment of what the report says when the operator's plugin list took precedence
# over the baseline's settings (the tree-baseline cells pin the whole sentence).
TOOK_PRECEDENCE = "took precedence"
# A fragment of the DEBUG line a pass logs when it cannot rebuild the lists from the
# configuration it recorded.
KEPT_THE_CONFIGURATION = "kept the recorded configuration"


@pytest.fixture(autouse=True)
def _online(monkeypatch):
    """Offline mode turns verification off from every source, whatever the settings."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)


def _context(
    tmp_path: Path, record: UntrustedDetectSecretsSettings | None = None
) -> PluginContext:
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    context.source_dir.mkdir(parents=True)
    context.output_dir.mkdir(parents=True)
    (context.source_dir / "settings.py").write_text("value = 1\n", encoding="utf-8")
    if record is not None:
        context.config._untrusted_detect_secrets_settings = record
    return context


def _scanner(context: PluginContext, **options) -> DetectSecretsScanner:
    return DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(**options)
        ),
    )


def _named_baseline(
    tmp_path: Path, *, where: str = "shared/team.baseline", **fields
) -> Path:
    """A baseline the operator names from outside the scanned tree, which lists the
    one plugin ``fields`` does not replace."""
    named = tmp_path / where
    named.parent.mkdir(parents=True, exist_ok=True)
    document = {
        "version": "1.5.0",
        "plugins_used": [{"name": "AWSKeyDetector"}],
        "results": {},
        "generated_at": "2026-01-01T00:00:00Z",
        **fields,
    }
    named.write_text(json.dumps(document), encoding="utf-8")
    return named


def _repository_config_beside(named: Path) -> UntrustedDetectSecretsSettings:
    """The record ``resolve_config`` leaves when a configuration the repository
    controls was read beside the operator's: the operator's own settings name
    ``named`` as the baseline and do not name the verification filter."""
    return UntrustedDetectSecretsSettings(
        reason="the configuration was read from the scanned repository",
        operator_verifies=False,
        operator_baseline=str(named),
    )


def _filter_paths(scanner: DetectSecretsScanner) -> list[str]:
    return [item.path for item in scanner.config.options.scan_settings.filters_used]


def _plugin_names(scanner: DetectSecretsScanner) -> list[str]:
    return [item.name for item in scanner.config.options.scan_settings.plugins_used]


def test_verification_survives_a_second_pass_under_a_repository_config(
    tmp_path, monkeypatch
):
    """The operator's baseline lists the verification filter, and a configuration
    the repository controls sits beside the operator's, which does not name that
    filter. The filter is the baseline's entry, not a config entry, so the first
    pass keeps it. A second pass over the same settings read it as a config entry
    the operator does not name and dropped it, which turned verification off.

    Red at 5349d369: the second pass drops the filter and ``_verification_permitted``
    reads False."""
    monkeypatch.chdir(tmp_path)
    named = _named_baseline(
        tmp_path,
        filters_used=[
            {"path": VERIFICATION_FILTER, "min_level": 2},
            {"path": BASELINE_FILTER},
        ],
    )
    scanner = _scanner(
        _context(tmp_path, _repository_config_beside(named)),
        baseline_file=str(named),
        scan_settings=DetectSecretsScanSettings(filters_used=[{"path": CONFIG_FILTER}]),
    )
    # The premises: the baseline's settings were applied, and its verification
    # filter stayed.
    assert _plugin_names(scanner) == ["AWSKeyDetector"]
    assert scanner._verification_permitted is True
    assert VERIFICATION_FILTER in _filter_paths(scanner)

    scanner._process_config_options()

    assert scanner._verification_permitted is True
    assert VERIFICATION_FILTER in _filter_paths(scanner)


def test_the_operators_same_path_entry_still_wins_after_a_second_pass(
    tmp_path, monkeypatch
):
    """The operator's word list entry for the baseline's path blocks the
    baseline's, and is then dropped because its own file is missing, so no word
    list filter is left. A second pass over the same settings no longer saw the
    operator's entry, added the baseline's back, confined it to the baseline's
    directory, kept it, and its word list started hiding candidates.

    Red at 5349d369: the second pass leaves a word list filter in the settings."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(module, "_module_importable", lambda name: True)
    named = _named_baseline(
        tmp_path,
        where="ops/baseline.json",
        filters_used=[{"path": WORDLIST_FILTER, "file_name": "words.txt"}],
    )
    (named.parent / "words.txt").write_text("EXAMPLEWORD\n", encoding="utf-8")
    scanner = _scanner(
        _context(tmp_path),
        baseline_file=str(named),
        scan_settings=DetectSecretsScanSettings(
            filters_used=[{"path": WORDLIST_FILTER, "file_name": "missing-words.txt"}]
        ),
    )
    # The premises: the baseline's settings were applied, and no word list filter
    # survived (the operator's entry beat the baseline's, then lost its file).
    assert _plugin_names(scanner) == ["AWSKeyDetector"]
    assert WORDLIST_FILTER not in _filter_paths(scanner)

    scanner._process_config_options()

    assert WORDLIST_FILTER not in _filter_paths(scanner)


def test_a_refused_baseline_entry_is_warned_about_once(tmp_path, monkeypatch, caplog):
    """A relative ``file://`` path in the baseline is refused, with a warning. The
    second pass merged the baseline's entries into the first pass's output and
    refused the same entry again, so each pass warned again.

    Red at 5349d369: the refusal is logged twice."""
    monkeypatch.chdir(tmp_path)
    named = _named_baseline(
        tmp_path,
        filters_used=[{"path": BASELINE_FILTER}, {"path": "file://relative/x.py::fn"}],
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(_context(tmp_path), baseline_file=str(named))
        scanner._process_config_options()

    # The premises: the baseline's settings were applied, and the relative entry
    # was refused, not kept.
    assert _plugin_names(scanner) == ["AWSKeyDetector"]
    assert _filter_paths(scanner) == [BASELINE_FILTER]
    refusals = [
        record.getMessage()
        for record in caplog.records
        if RELATIVE_FILE_REFUSAL in record.getMessage()
    ]
    assert len(refusals) == 1, refusals


def test_the_as_written_record_holds_only_the_configurations_entries(
    tmp_path, monkeypatch
):
    """``_operator_filters_as_written`` is what the report compares a baseline's
    entries with: the entries of the configuration, as written. A second pass
    recorded the baseline's merged entries too, so an entry copied from the
    baseline read as one the operator had written.

    Red at 5349d369: after the second pass the record holds all three entries."""
    monkeypatch.chdir(tmp_path)
    named = _named_baseline(
        tmp_path,
        filters_used=[
            {"path": EXCLUDE_VALUE_FILTER, "pattern": [".*"]},
            {"path": EXCLUDE_LINE_FILTER, "pattern": [".*"]},
        ],
    )
    own = {"path": CONFIG_FILTER}
    scanner = _scanner(
        _context(tmp_path),
        baseline_file=str(named),
        scan_settings=DetectSecretsScanSettings(filters_used=[own]),
    )
    # The premises: the baseline's exclusions were merged in beside the
    # configuration's entry, and only that entry is recorded as written.
    assert sorted(_filter_paths(scanner)) == sorted(
        [EXCLUDE_VALUE_FILTER, EXCLUDE_LINE_FILTER, CONFIG_FILTER]
    )
    assert scanner._operator_filters_as_written() == [own]

    scanner._process_config_options()

    assert scanner._operator_filters_as_written() == [own]


def test_two_passes_give_the_same_effective_settings(tmp_path, monkeypatch):
    """The effective settings and the verification decision after a second pass are
    the first pass's. The baseline lists its verification filter, a heuristic
    filter and a ``file://`` entry spelled through ``sub/..``, so the path it is
    kept under (``honored_path`` returns the resolved path) is not the text the
    baseline wrote. The second pass merged that entry once more, since its written
    spelling was not among the paths of the list the first pass left.

    The spelling is ``<dir>/sub/../filters/f.py``: ``honored_path`` resolves it
    with ``os.path.realpath``, which folds the ``..``, and a file outside the
    scanned tree and every checkout is honored.

    Red at 5349d369: the second pass drops the verification filter and merges the
    rewritten ``file://`` entry again."""
    monkeypatch.chdir(tmp_path)
    shared = tmp_path / "shared"
    (shared / "sub").mkdir(parents=True)
    (shared / "filters").mkdir()
    (shared / "filters" / "f.py").write_text(
        "def fn(value):\n    return False\n", encoding="utf-8"
    )
    spelled = f"file://{shared.as_posix()}/sub/../filters/f.py::fn"
    named = _named_baseline(
        tmp_path,
        filters_used=[
            {"path": VERIFICATION_FILTER, "min_level": 2},
            {"path": BASELINE_FILTER},
            {"path": spelled},
        ],
    )
    scanner = _scanner(
        _context(tmp_path, _repository_config_beside(named)),
        baseline_file=str(named),
        scan_settings=DetectSecretsScanSettings(filters_used=[{"path": CONFIG_FILTER}]),
    )
    # The premises: the verification filter stayed, and the ``file://`` entry is
    # kept once, under the resolved path and not under the text the baseline wrote.
    honored = (
        f"file://{Path(os.path.realpath(shared / 'filters' / 'f.py')).as_posix()}::fn"
    )
    assert honored != spelled
    assert [path for path in _filter_paths(scanner) if path.startswith("file://")] == [
        honored
    ]
    assert scanner._verification_permitted is True
    settings_after_the_first_pass = scanner.config.options.scan_settings.model_dump()

    scanner._process_config_options()

    assert (
        scanner.config.options.scan_settings.model_dump()
        == settings_after_the_first_pass
    )
    assert scanner._verification_permitted is True


# --------------------------------------------------------------------------- #
# A caller changes one list between passes, and a pass that cannot start from
# the recorded configuration
# --------------------------------------------------------------------------- #


def _scanner_over_a_named_baseline(tmp_path: Path, monkeypatch) -> DetectSecretsScanner:
    """The construction the cells below share, after its first pass.

    The operator names a baseline outside the scanned tree that lists the
    verification filter and a heuristic filter. A configuration the repository
    controls sits beside the operator's, which does not name the verification
    filter, and the operator's own settings list one filter and name no plugin.
    The first pass fills in the baseline's plugin and merges its filters beside the
    configuration's, so each list then holds entries of both kinds."""
    monkeypatch.chdir(tmp_path)
    named = _named_baseline(
        tmp_path,
        filters_used=[
            {"path": VERIFICATION_FILTER, "min_level": 2},
            {"path": BASELINE_FILTER},
        ],
    )
    scanner = _scanner(
        _context(tmp_path, _repository_config_beside(named)),
        baseline_file=str(named),
        scan_settings=DetectSecretsScanSettings(filters_used=[{"path": CONFIG_FILTER}]),
    )
    # The premises: the baseline's settings were applied beside the configuration's
    # filter, which is the only entry recorded as written.
    assert _plugin_names(scanner) == ["AWSKeyDetector"]
    assert scanner._verification_permitted is True
    assert VERIFICATION_FILTER in _filter_paths(scanner)
    assert scanner._operator_filters_as_written() == [{"path": CONFIG_FILTER}]
    return scanner


def _a_pass_over_what_the_last_pass_left_repeats_it(
    scanner: DetectSecretsScanner,
) -> None:
    """Run the pass once more over the settings as the last pass left them, and
    compare: the effective settings and the verification decision do not move."""
    settings = scanner.config.options.scan_settings.model_dump()
    verification = scanner._verification_permitted

    scanner._process_config_options()

    assert scanner.config.options.scan_settings.model_dump() == settings
    assert scanner._verification_permitted is verification


def _lines_naming(caplog, fragment: str) -> list[logging.LogRecord]:
    return [record for record in caplog.records if fragment in record.getMessage()]


def test_a_filter_added_after_a_pass_keeps_the_baselines_settings_applying(
    tmp_path, monkeypatch, caplog
):
    """The operator's baseline filled in its plugin and merged its filters beside the
    configuration's on the first pass, and a caller then adds a filter to the
    configuration's list. The plugins list is untouched, so it starts again from the
    configuration (no plugin named), and the entries the baseline put in the filters
    list are the pass's own, not the caller's: the baseline's settings still apply,
    none of its entries is recorded as the operator's, and nothing says the plugin
    list took precedence. A third pass over what the second left repeats it. The
    precedence check reads INFO and above: that report is logged at INFO when the
    baseline lists no plugin or exclusion the scan does not run as listed, so a
    WARNING read could not fail.

    Red at 4e0fef0b: the second pass takes both lists as the configuration, reads the
    filled-in plugin as one the operator named, and records the baseline's merged
    filters as written."""
    scanner = _scanner_over_a_named_baseline(tmp_path, monkeypatch)
    scanner.config.options.scan_settings.filters_used.append(
        DetectSecretsScanSettingsFiltersUsed(path=X_FILTER)
    )
    caplog.clear()

    with caplog.at_level(logging.INFO, logger=ASH_LOGGER.name):
        scanner._process_config_options()

    assert _plugin_names(scanner) == ["AWSKeyDetector"]
    assert scanner._verification_permitted is True
    paths = _filter_paths(scanner)
    assert VERIFICATION_FILTER in paths
    assert CONFIG_FILTER in paths
    assert X_FILTER in paths
    assert scanner._operator_filters_as_written() == [
        {"path": CONFIG_FILTER},
        {"path": X_FILTER},
    ]
    reported = [
        record.getMessage()
        for record in caplog.records
        if record.levelno >= logging.INFO
    ]
    assert not any(TOOK_PRECEDENCE in message for message in reported), reported

    _a_pass_over_what_the_last_pass_left_repeats_it(scanner)


def test_a_plugin_added_after_a_pass_is_the_only_named_plugin(tmp_path, monkeypatch):
    """The same construction, and a caller adds a plugin to the plugins list. The
    added plugin counts as one the configuration named; the entries the baseline
    filled in on the first pass do not, and are gone, so the scan runs the added
    plugin alone. The filters list is untouched, so it starts again from the
    configuration, and the as-written record is the first pass's. A third pass over
    what the second left repeats it.

    Red at 4e0fef0b: the second pass takes both lists as the configuration, so the
    filled-in plugin reads as named beside the added one, and the as-written record
    takes the whole derived filter list."""
    scanner = _scanner_over_a_named_baseline(tmp_path, monkeypatch)
    scanner.config.options.scan_settings.plugins_used.append(
        DetectSecretsScanSettingsPluginsUsed(name=ADDED_PLUGIN)
    )

    scanner._process_config_options()

    assert _plugin_names(scanner) == [ADDED_PLUGIN]
    assert scanner._operator_filters_as_written() == [{"path": CONFIG_FILTER}]

    _a_pass_over_what_the_last_pass_left_repeats_it(scanner)


def test_both_lists_replaced_before_a_second_pass_are_taken_as_written(
    tmp_path, monkeypatch
):
    """Control for the two cells above. A caller who replaces both lists wrote every
    entry in them, so each is taken as written: the added plugin is the only one
    named and the added filter the only one recorded.

    Control: green at 4e0fef0b, where a pass over two changed lists already took them
    as written, and after the change, where no entry of either list is one the last
    pass's records know."""
    scanner = _scanner_over_a_named_baseline(tmp_path, monkeypatch)
    settings = scanner.config.options.scan_settings
    settings.filters_used = [DetectSecretsScanSettingsFiltersUsed(path=X_FILTER)]
    settings.plugins_used = [DetectSecretsScanSettingsPluginsUsed(name=ADDED_PLUGIN)]

    scanner._process_config_options()

    assert _plugin_names(scanner) == [ADDED_PLUGIN]
    assert scanner._operator_filters_as_written() == [{"path": X_FILTER}]


def test_a_failed_restore_keeps_the_snapshot_and_the_records(
    tmp_path, monkeypatch, caplog
):
    """A pass that cannot rebuild the lists from the recorded configuration keeps
    the record. The rebuild answers None here, so the lists stay as the last pass
    left them and that pass derives over them; the snapshot is not replaced by what
    that derived, and one DEBUG line says so. The next pass, with the rebuild working
    again, starts from the kept snapshot: the baseline's verification filter applies
    and the as-written record is the first pass's.

    The degraded pass reads the derived list as the configuration, so it records the
    baseline's merged entries as written too (the named limit of a failed restore).
    The record is therefore asserted as a superset of the first pass's: every entry
    the last pass recorded is still there.

    Red at 4e0fef0b: the failed restore falls through, overwrites the snapshot with
    the derived lists and logs nothing, and every later pass keeps that answer."""
    scanner = _scanner_over_a_named_baseline(tmp_path, monkeypatch)
    snapshot_before = scanner._settings_as_configured
    written_before = scanner._operator_filters_as_written()

    with monkeypatch.context() as patch:
        patch.setattr(
            DetectSecretsScanner,
            "_entries_from_dumps",
            staticmethod(lambda plugins, filters: None),
        )
        with caplog.at_level(logging.DEBUG, logger=ASH_LOGGER.name):
            scanner._process_config_options()

    assert scanner._settings_as_configured is snapshot_before
    written = scanner._operator_filters_as_written()
    assert all(dump in written for dump in written_before), written
    kept = _lines_naming(caplog, KEPT_THE_CONFIGURATION)
    assert [record.levelno for record in kept] == [logging.DEBUG]

    # The patch is undone: the pass restores from the snapshot that was kept.
    scanner._process_config_options()

    assert scanner._verification_permitted is True
    assert scanner._operator_filters_as_written() == written_before


def test_a_dump_that_cannot_be_copied_is_a_failed_restore_not_a_raise(
    tmp_path, monkeypatch, caplog
):
    """A dump that ``copy.deepcopy`` cannot copy fails the restore as a dump that does
    not validate does: the pass raises nothing, the snapshot is kept, and the DEBUG
    line says so. Only the scanner module's own binding of ``copy`` is replaced (its
    ``deepcopy`` raises ``copy.Error``, and ``Error`` is the real class), so no other
    code's copy fails.

    Red at 4e0fef0b: ``copy.Error`` is not among the errors the restore catches, so
    the pass raises."""
    scanner = _scanner_over_a_named_baseline(tmp_path, monkeypatch)
    snapshot_before = scanner._settings_as_configured

    def refuse(dump):
        raise copy.Error("refused")

    with monkeypatch.context() as patch:
        patch.setattr(
            module,
            "copy",
            types.SimpleNamespace(deepcopy=refuse, Error=copy.Error),
        )
        with caplog.at_level(logging.DEBUG, logger=ASH_LOGGER.name):
            scanner._process_config_options()

    assert scanner._settings_as_configured is snapshot_before
    kept = _lines_naming(caplog, KEPT_THE_CONFIGURATION)
    assert [record.levelno for record in kept] == [logging.DEBUG]


def test_a_pass_after_one_that_raised_midway_starts_from_the_snapshot(
    tmp_path, monkeypatch
):
    """A pass that raised midway leaves its lists half derived, and the next pass
    starts from the recorded configuration, not from them. The trust rules run after
    the baseline's entries are merged in and the as-written record is taken, so a
    failure there leaves merged entries in both lists. The pass after it restores
    both lists from the snapshot: the settings and the as-written record are the
    first pass's. (A change a caller made between the failed pass and the retry reads
    as part of the half-derived lists, and the snapshot overrides it.)

    Red at 4e0fef0b: the pass after the one that raised finds no derived dump to
    compare with, takes the partial lists as the configuration, and records the merged
    entries as written."""
    scanner = _scanner_over_a_named_baseline(tmp_path, monkeypatch)
    settings_after_the_first_pass = scanner.config.options.scan_settings.model_dump()
    written_before = scanner._operator_filters_as_written()

    def die_midway(self, **kwargs):
        raise RuntimeError("midway")

    with monkeypatch.context() as patch:
        patch.setattr(DetectSecretsScanner, "_apply_settings_trust", die_midway)
        with pytest.raises(RuntimeError, match="midway"):
            scanner._process_config_options()

    scanner._process_config_options()

    assert (
        scanner.config.options.scan_settings.model_dump()
        == settings_after_the_first_pass
    )
    assert scanner._verification_permitted is True
    assert scanner._operator_filters_as_written() == written_before


def _relative_file_refusals(caplog) -> list[str]:
    return [
        record.getMessage()
        for record in caplog.records
        if RELATIVE_FILE_REFUSAL in record.getMessage()
    ]


def test_two_refused_entries_of_one_kind_each_warn(tmp_path, monkeypatch, caplog):
    """The baseline lists two relative ``file://`` entries, and each is refused. The
    refusal's text names the setting and not the entry (the entry's path can come from
    the environment), so the two lines are the same text. Each entry still gets its
    warning, and a later pass over the same configuration refuses both again without
    repeating either.

    Red at 4e0fef0b: the warnings are keyed on their text alone, so the second entry's
    is taken for a repeat of the first's and one warning is logged."""
    monkeypatch.chdir(tmp_path)
    named = _named_baseline(
        tmp_path,
        filters_used=[
            {"path": BASELINE_FILTER},
            {"path": "file://relative/x.py::fn"},
            {"path": "file://relative/y.py::fn"},
        ],
    )

    with caplog.at_level(logging.WARNING):
        scanner = _scanner(_context(tmp_path), baseline_file=str(named))
        after_the_first_pass = _relative_file_refusals(caplog)
        scanner._process_config_options()
        after_the_second_pass = _relative_file_refusals(caplog)

    # The premises: the baseline's settings were applied, and both relative entries
    # were refused, not kept.
    assert _plugin_names(scanner) == ["AWSKeyDetector"]
    assert _filter_paths(scanner) == [BASELINE_FILTER]
    assert len(after_the_first_pass) == 2, after_the_first_pass
    assert len(after_the_second_pass) == 2, after_the_second_pass


def test_a_refusal_key_holds_the_level_and_the_entry(tmp_path, monkeypatch):
    """The key a refusal is remembered under is the log level, the entry and the text.
    The same text at a higher level is a new line; two refused entries of one kind
    have one text between them and are each new once; and a mapping entry's key order
    is not part of its key, so the same items in another order are the same entry.

    It tests the key and not the note, because no pass logs the same note first at
    INFO and then at WARNING.

    Red at 4e0fef0b: ``_is_new_refusal`` takes the text alone there, so the keyword
    call raises ``TypeError``."""
    monkeypatch.chdir(tmp_path)
    scanner = _scanner(_context(tmp_path))

    # The same text with no entry: the level is part of the key.
    text = "a refusal that names no entry"
    assert scanner._is_new_refusal(text, level=logging.INFO) is True
    assert scanner._is_new_refusal(text, level=logging.WARNING) is True
    assert scanner._is_new_refusal(text, level=logging.WARNING) is False

    # Two entries of one kind have one text, so the entry tells them apart.
    text = "a refusal that names the setting and not the entry"
    first = {"path": "file://relative/x.py::fn"}
    second = {"path": "file://relative/y.py::fn"}
    assert scanner._is_new_refusal(text, entry=first) is True
    assert scanner._is_new_refusal(text, entry=second) is True
    assert scanner._is_new_refusal(text, entry=first) is False

    # The same items in another key order are the same entry. The premise: the two
    # mappings really list their keys in different orders.
    text = "a refusal that names a mapping entry"
    as_written = {"path": "a", "min_level": 2}
    reordered = {"min_level": 2, "path": "a"}
    assert list(as_written) != list(reordered)
    assert scanner._is_new_refusal(text, entry=as_written) is True
    assert scanner._is_new_refusal(text, entry=reordered) is False
