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
"""

from __future__ import annotations

import json
import logging
import os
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
)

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
