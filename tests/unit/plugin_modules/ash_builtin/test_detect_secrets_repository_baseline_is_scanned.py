# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The baseline a repository commits is scanned like any file; only the echoes of its own entries are dropped.

A baseline the scanned repository controls is handed to the worker as an
ordinary file, because leaving it out of the scan set let a repository hide
anything it put in a file of that name (``{"results": {}, "notes": "<key>"}``).
detect-secrets reads such a file as it reads any other, and it reads every
``hashed_secret`` the baseline lists twice: the hex detectors take the value
as a high-entropy string, and the keyword detector takes it as the value of a
key whose name contains ``secret``. The scan has to drop what those detectors
make of the entries and nothing else on the file, whichever detector made it.

The first group replaces the worker with a stand-in that returns findings of
several types on a hash the baseline lists. The second group runs the real
worker over a baseline with two entries, which is the only way to see what the
detectors really make of the file.

The last group is about the filter that skips every file of one name
(``is_baseline_file``), which detect-secrets matches by base name. The operator's
own copy of it is handed to the worker and the scan says what it does, once; an
entry that has no filename, which detect-secrets cannot run, stops the scan before
the worker starts; and the advice for an operator whose plugin list took
precedence over their baseline, and the advice for keeping a baseline's
exclusions, never lead to a copy of it, since that copy would skip the tree's own
``.secrets.baseline`` too.
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.config.path_trust import OperatorPaths
from automated_security_helper.config.secret_verification_trust import (
    UntrustedDetectSecretsSettings,
)
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
    BASELINE_WARNING_MAX_NAME_CHARS,
    HEX_HIGH_ENTROPY_TYPE,
    IS_BASELINE_FILE_FILTER,
    SHOULD_EXCLUDE_FILE_FILTER,
    WORDLIST_FILTER,
    DetectSecretsScanner,
    DetectSecretsScannerConfig,
    DetectSecretsScannerConfigOptions,
    DetectSecretsScanSettings,
    DetectSecretsScanSettingsFiltersUsed,
    DetectSecretsScanSettingsPluginsUsed,
    _detect_secrets_api,
)

pytestmark = pytest.mark.usefixtures("no_tool_probes", "checkouts_below_tmp_path")

BASELINE_NAME = ".secrets.baseline"
# Assembled at runtime so this file holds no key-shaped literal for ASH's own
# self-scan to report. AWS's documentation placeholders.
LISTED_ONE = "".join(["AKIA", "IOSFODNN7", "EXAMPLE"])  # noqa: FLY002
LISTED_TWO = "".join(["AKIA", "I44QH8DHB", "EXAMPLE"])  # noqa: FLY002
PLANTED = "".join(["AKIA", "ZZZZZZZZZ", "EXAMPLE"])  # noqa: FLY002
AWS_RULE = "SECRET-AWS-ACCESS-KEY"

# The filter detect-secrets writes into every baseline it updates with
# ``--baseline``, naming the baseline: it skips every file of that name.
SKIP_BY_NAME = {"path": IS_BASELINE_FILE_FILTER, "filename": BASELINE_NAME}
# A pattern a baseline carries that matches the baseline's own name.
EXCLUDE_THE_BASELINE = {
    "path": SHOULD_EXCLUDE_FILE_FILTER,
    "pattern": [r"^\.secrets\.baseline$"],
}
UUID_FILTER = {"path": "detect_secrets.filters.heuristic.is_potential_uuid"}


def _hash(secret: str) -> str:
    from detect_secrets.core.potential_secret import PotentialSecret

    return PotentialSecret.hash_secret(secret)


def _context(tmp_path: Path) -> PluginContext:
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    context.source_dir.mkdir(parents=True)
    context.output_dir.mkdir(parents=True)
    return context


def _write_baseline(
    source: Path,
    *,
    notes: str | None = None,
    filters_used: list | None = None,
    path: Path | None = None,
) -> str:
    """A baseline of the shape ``detect-secrets scan`` writes: two listed
    entries, one per line, and the detectors a repository ordinarily has on.
    ``filters_used`` is what the file carries as its filters, and ``path`` is
    the file it is written to (the tree's own, by default). Returns the text,
    so a test can find the line a key sits on."""
    document: dict = {
        "version": "1.5.0",
        "plugins_used": [
            {"name": "AWSKeyDetector"},
            {"name": "HexHighEntropyString", "limit": 3.0},
            {"name": "KeywordDetector", "keyword_exclude": ""},
        ],
        "filters_used": filters_used or [],
        "results": {
            "settings.py": [
                {
                    "type": "AWS Access Key",
                    "filename": "settings.py",
                    "hashed_secret": _hash(LISTED_ONE),
                    "is_verified": False,
                    "line_number": 1,
                },
                {
                    "type": "AWS Access Key",
                    "filename": "settings.py",
                    "hashed_secret": _hash(LISTED_TWO),
                    "is_verified": False,
                    "line_number": 2,
                },
            ]
        },
        "generated_at": "2026-01-01T00:00:00Z",
    }
    if notes is not None:
        document["notes"] = notes
    text = json.dumps(document, indent=2) + "\n"
    (path or source / BASELINE_NAME).write_text(text, encoding="utf-8")
    return text


def _on_the_baseline(report) -> list[tuple[str, int | None]]:
    """(rule id, line) of every finding located in the baseline file."""
    found = []
    for result in report.runs[0].results:
        location = result.locations[0].physicalLocation.root
        if location.artifactLocation.uri == BASELINE_NAME:
            found.append((result.ruleId, location.region.startLine))
    return sorted(found)


@pytest.mark.unit
@pytest.mark.parametrize(
    "echo_type",
    [HEX_HIGH_ENTROPY_TYPE, "Secret Keyword", "Base64 High Entropy String"],
)
def test_a_finding_on_a_listed_hash_is_dropped_whichever_detector_made_it(
    tmp_path, monkeypatch, echo_type
):
    """The finding the keyword detector makes on ``"hashed_secret": "<hex>"``
    is keyed by the hash of the hex, as the hex detectors' is. Both are the
    baseline's own entries read back, and neither is a finding. A value the
    baseline does not list, found by the same detector, stays: the drop is by
    the value, not by the type. Before, only the hex type was dropped, and every
    entry of a committed baseline came back as a keyword finding on the file."""
    from detect_secrets.core.potential_secret import PotentialSecret

    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source)
    listed = _hash(LISTED_ONE)
    unlisted = _hash(LISTED_TWO + "-not-listed")
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())
    assert scanner._baseline_in_use()
    assert scanner._baseline_entries_trusted() is False

    def scanned(self, *, baseline, scan_paths, scan_settings_dict, **kwargs):
        collection_cls, _, _ = _detect_secrets_api()
        collection = collection_cls()
        collection.root = self._secrets_collection.root
        for secret, line in ((listed, 9), (unlisted, 3)):
            collection[BASELINE_NAME].add(
                PotentialSecret(
                    echo_type, BASELINE_NAME, secret=secret, line_number=line
                )
            )
        return collection

    monkeypatch.setattr(type(scanner), "_scan_in_worker", scanned)

    report = scanner.scan(target=source, target_type="source")

    rule = "SECRET-" + "-".join(echo_type.upper().split())
    assert _on_the_baseline(report) == [(rule, 3)]


@pytest.mark.unit
@pytest.mark.parametrize(
    "echo_type",
    [HEX_HIGH_ENTROPY_TYPE, "Secret Keyword", "Base64 High Entropy String"],
)
def test_a_listed_value_the_baseline_also_holds_elsewhere_is_not_an_echo(
    tmp_path, monkeypatch, echo_type
):
    """A repository can write a live token of the shape of a hash into a
    ``hashed_secret`` slot and the same token under another key. detect-secrets
    makes one finding on it (a finding is keyed by file, hash and type), and
    that finding is on a value the baseline holds outside its entries, so it is
    not the entry read back and stays. An entry whose value is found nowhere
    else is still dropped, and so is a finding on a value the baseline does
    not list. Before, the hash alone decided, and the token vanished with the
    entries."""
    from detect_secrets.core.potential_secret import PotentialSecret

    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=_hash(LISTED_ONE))
    repeated = _hash(LISTED_ONE)
    entry_only = _hash(LISTED_TWO)
    unlisted = _hash(LISTED_TWO + "-not-listed")
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())
    assert scanner._baseline_in_use()
    assert scanner._baseline_entries_trusted() is False

    def scanned(self, *, baseline, scan_paths, scan_settings_dict, **kwargs):
        collection_cls, _, _ = _detect_secrets_api()
        collection = collection_cls()
        collection.root = self._secrets_collection.root
        for secret, line in ((repeated, 9), (entry_only, 5), (unlisted, 3)):
            collection[BASELINE_NAME].add(
                PotentialSecret(
                    echo_type, BASELINE_NAME, secret=secret, line_number=line
                )
            )
        return collection

    monkeypatch.setattr(type(scanner), "_scan_in_worker", scanned)

    report = scanner.scan(target=source, target_type="source")

    rule = "SECRET-" + "-".join(echo_type.upper().split())
    assert _on_the_baseline(report) == [(rule, 3), (rule, 9)]


@pytest.mark.unit
@pytest.mark.parametrize(
    "document",
    [["results"], "results", 7, None, [], {}, {"results": []}],
    ids=["list", "string", "number", "none", "empty-list", "empty", "no-results"],
)
def test_a_document_that_is_not_a_baseline_lists_no_hash_echoes(document):
    """The echo set is built from the parsed baseline document. A document
    that is not a mapping has no entries, so it lists none, and the check for
    that comes before the first lookup on it. Before, a non-empty list, a
    string or a number raised ``AttributeError`` on ``.get``."""
    assert DetectSecretsScanner._baseline_hash_echoes(document) == frozenset()


@pytest.mark.integration
def test_the_real_worker_reports_a_listed_value_that_is_also_under_notes(
    tmp_path, monkeypatch
):
    """The baseline of two listed entries, with the first entry's value repeated
    under ``notes``. Run by the real worker: the entries' echoes are still
    dropped, and what the detectors find on the repeated value is reported,
    on the line of the entry or of the key, and on no other line."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    repeated = _hash(LISTED_ONE)
    text = _write_baseline(source, notes=repeated)
    lines_holding_it = {
        number
        for number, content in enumerate(text.splitlines(), 1)
        if repeated in content
    }
    assert len(lines_holding_it) == 2
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())
    assert scanner._baseline_in_use()
    assert scanner._baseline_entries_trusted() is False

    report = scanner.scan(target=source, target_type="source")

    assert report is not False
    found = _on_the_baseline(report)
    assert found
    assert {line for _, line in found} <= lines_holding_it


@pytest.mark.integration
def test_the_real_worker_reports_only_what_the_baseline_hides_in_a_key_of_its_own(
    tmp_path, monkeypatch
):
    """A baseline of two listed entries and a ``notes`` key holding a live key:
    the finding set on the file is exactly the key under ``notes``. The
    entries' echoes, from the hex detector and from the keyword detector, are
    not in it. Run by the real worker, because the detectors' reading of the
    file is the thing under test."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    text = _write_baseline(source, notes=PLANTED)
    line = next(
        number
        for number, content in enumerate(text.splitlines(), 1)
        if PLANTED in content
    )
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())
    assert scanner._baseline_in_use()
    assert scanner._baseline_entries_trusted() is False

    report = scanner.scan(target=source, target_type="source")

    assert report is not False
    assert _on_the_baseline(report) == [(AWS_RULE, line)]


@pytest.mark.integration
def test_the_real_worker_reports_nothing_on_a_baseline_that_only_lists(
    tmp_path, monkeypatch
):
    """The common case: a committed baseline of two entries and nothing else.
    Scanned by the real worker with the default plugins, which include the three
    the baseline lists (AWS keys, hex entropy and keywords), it reports nothing
    on the file, as it did before the baseline was scanned at all."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source)
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())

    report = scanner.scan(target=source, target_type="source")

    assert report is not False
    assert _on_the_baseline(report) == []


def _recording_worker(scanner, monkeypatch) -> dict:
    """Replace the worker with one that returns nothing and records what the
    scan handed it: the names of the files, whether the settings hold a
    ``filters_used`` at all (``entries`` reads a list that is left out and an
    empty one alike), the entries, and the paths of the filters. A scan that stops
    before the worker leaves the record empty."""
    seen: dict = {}

    def scanned(self, *, baseline, scan_paths, scan_settings_dict, **kwargs):
        seen["names"] = sorted(Path(path).name for path in scan_paths)
        seen["has_filters_used"] = "filters_used" in scan_settings_dict
        seen["entries"] = list(scan_settings_dict.get("filters_used", []))
        seen["filters"] = [item.get("path") for item in seen["entries"]]
        collection_cls, _, _ = _detect_secrets_api()
        collection = collection_cls()
        collection.root = self._secrets_collection.root
        return collection

    monkeypatch.setattr(type(scanner), "_scan_in_worker", scanned)
    return seen


@pytest.mark.unit
def test_the_filter_that_skips_files_by_name_is_not_taken_from_the_repositorys_baseline(
    tmp_path, monkeypatch
):
    """``detect-secrets scan --baseline`` writes ``is_baseline_file`` into the
    baseline, naming it, and the worker skips every file of that name. Read
    from a baseline the repository controls, the name is the repository's
    choice, so the file is in the scan set and never scanned. The worker is not
    handed the filter, and none of the repository baseline's other filters
    either: a baseline in the tree sets no filters."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, filters_used=[SKIP_BY_NAME, UUID_FILTER])
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())
    assert scanner._baseline_entries_trusted() is False
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert BASELINE_NAME in seen["names"]
    assert UUID_FILTER["path"] not in seen["filters"]
    assert IS_BASELINE_FILE_FILTER not in seen["filters"]


@pytest.mark.unit
def test_the_operators_own_name_filter_still_reaches_the_worker(tmp_path, monkeypatch):
    """The same filter written in the operator's own settings is the operator's
    to use, and a baseline entry for the same path yields to it."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, filters_used=[SKIP_BY_NAME])
    settings = DetectSecretsScanSettings(
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(
                path=IS_BASELINE_FILE_FILTER, filename="vendored.baseline"
            )
        ]
    )
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(scan_settings=settings)
        ),
    )
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    # The whole entry, not its count: a merge that kept the baseline's entry
    # (naming ``.secrets.baseline``) in place of the operator's would pass a
    # count of one.
    assert [
        item.get("filename")
        for item in seen["entries"]
        if item.get("path") == IS_BASELINE_FILE_FILTER
    ] == ["vendored.baseline"]


@pytest.mark.unit
def test_the_operators_own_baseline_does_not_hand_its_name_filter_to_the_worker(
    tmp_path, monkeypatch
):
    """A baseline the operator names outside the tree is left out of the scan
    set by its path, so the filter it carries has no job in the worker, which
    is never handed a baseline. The filter compares file names alone, so
    handing it over would only skip other files of that name."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    (source / "kept.py").write_text("x = 1\n", encoding="utf-8")
    baseline = tmp_path / "operator.baseline"
    _write_baseline(
        source,
        filters_used=[{"path": IS_BASELINE_FILE_FILTER, "filename": baseline.name}],
        path=baseline,
    )
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(baseline_file=str(baseline))
        ),
    )
    assert scanner._baseline_entries_trusted() is True
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert IS_BASELINE_FILE_FILTER not in seen["filters"]
    assert "kept.py" in seen["names"]


@pytest.mark.unit
def test_an_operator_baselines_default_name_filter_does_not_skip_the_trees_baseline(
    tmp_path, monkeypatch
):
    """``detect-secrets scan --baseline .secrets.baseline`` writes a filter
    naming that file, and the worker skips every file of that name. The
    operator's baseline lives outside the tree under another name here, and the
    scanned tree commits its own ``.secrets.baseline``, which is a file like any
    other once another baseline is in use: it stays in the scan set and the
    filter is not handed to the worker, so what the file holds is read."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    operator = tmp_path / "operator.baseline"
    _write_baseline(source, filters_used=[SKIP_BY_NAME], path=operator)
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(baseline_file=str(operator))
        ),
    )
    assert scanner._baseline_entries_trusted() is True
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert BASELINE_NAME in seen["names"]
    assert IS_BASELINE_FILE_FILTER not in seen["filters"]


@pytest.mark.unit
def test_a_pattern_in_the_repositorys_baseline_does_not_drop_the_baseline_from_the_scan(
    tmp_path, monkeypatch
):
    """The baseline's own ``should_exclude_file`` patterns would leave files out
    of the scan set, and a repository could name the baseline itself. A baseline
    in the tree sets no filters, so neither pattern applies and both files are
    scanned."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    (source / "kept.py").write_text("x = 1\n", encoding="utf-8")
    (source / "skipped.py").write_text("x = 2\n", encoding="utf-8")
    _write_baseline(
        source,
        filters_used=[
            {
                "path": SHOULD_EXCLUDE_FILE_FILTER,
                "pattern": [r"^\.secrets\.baseline$", r"^skipped\.py$"],
            }
        ],
    )
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())
    assert scanner._baseline_entries_trusted() is False
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert seen["names"] == [BASELINE_NAME, "kept.py", "skipped.py"]


@pytest.mark.unit
def test_a_pattern_the_operator_wrote_still_drops_the_baseline_from_the_scan(
    tmp_path, monkeypatch
):
    """The operator's own exclusion patterns are theirs to write: one that names
    the repository's baseline leaves it out of the scan set."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    (source / "kept.py").write_text("x = 1\n", encoding="utf-8")
    _write_baseline(source)
    settings = DetectSecretsScanSettings(
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(
                path=SHOULD_EXCLUDE_FILE_FILTER, pattern=[r"^\.secrets\.baseline$"]
            )
        ]
    )
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(scan_settings=settings)
        ),
    )
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert seen["names"] == ["kept.py"]


@pytest.mark.integration
@pytest.mark.parametrize(
    "filter_entry",
    [SKIP_BY_NAME, EXCLUDE_THE_BASELINE],
    ids=["skip_by_name", "exclude_pattern"],
)
def test_the_real_worker_reads_a_key_in_a_baseline_that_carries_a_filter_naming_itself(
    tmp_path, monkeypatch, filter_entry
):
    """A baseline that carries a filter naming itself, by file name or by
    exclusion pattern, with a live key under a key of its own. The real worker
    reports the key: the file is neither left out of the scan set nor skipped
    by the worker."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    text = _write_baseline(source, notes=PLANTED, filters_used=[filter_entry])
    line = next(
        number
        for number, content in enumerate(text.splitlines(), 1)
        if PLANTED in content
    )
    scanner = DetectSecretsScanner(context=context, config=DetectSecretsScannerConfig())
    assert scanner._baseline_entries_trusted() is False

    report = scanner.scan(target=source, target_type="source")

    assert report is not False
    assert _on_the_baseline(report) == [(AWS_RULE, line)]


# --------------------------------------------------------------------------- #
# A configuration the repository wrote is not the operator's
# --------------------------------------------------------------------------- #

NAME_FILTER_OF_THE_REPOSITORY = {
    "path": IS_BASELINE_FILE_FILTER,
    "filename": BASELINE_NAME,
}


def _operator_document(*entries: dict) -> dict:
    """The operator's trusted base config, as ``resolve_config`` records it in
    ``AshConfig._operator_paths``, holding these ``filters_used`` entries."""
    return {
        "scanners": {
            "detect_secrets": {
                "options": {"scan_settings": {"filters_used": list(entries)}}
            }
        }
    }


def _scanner_read_from_the_repository(
    context: PluginContext, repository_entries: list[dict], *operator_entries: dict
) -> DetectSecretsScanner:
    """A scanner whose merged ``filters_used`` holds ``repository_entries``, in
    a configuration read from the repository's own files (the record
    ``resolve_config`` leaves on it). ``operator_entries`` are the entries the
    operator's own configuration names as well; with none, the operator's
    configuration names no filter."""
    context.config._untrusted_detect_secrets_settings = UntrustedDetectSecretsSettings(
        reason="the configuration was read from the scanned repository"
    )
    if operator_entries:
        context.config._operator_paths = OperatorPaths(
            documents=[_operator_document(*operator_entries)]
        )
    settings = DetectSecretsScanSettings(
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(**entry)
            for entry in repository_entries
        ]
    )
    return DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(scan_settings=settings)
        ),
    )


@pytest.mark.unit
def test_a_repository_written_name_filter_is_not_handed_to_the_worker(
    tmp_path, monkeypatch
):
    """The baseline holds a key under ``notes`` and the repository's committed
    config names the baseline in ``is_baseline_file``. The worker skips every
    file of that name, so the key is never read: the same outcome the filter
    read from the baseline itself is kept from. The configuration is the
    repository's, not the operator's, so the worker is not handed the filter
    and the baseline is in the scan set."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_read_from_the_repository(
        context, [NAME_FILTER_OF_THE_REPOSITORY, UUID_FILTER]
    )
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert BASELINE_NAME in seen["names"]
    assert UUID_FILTER["path"] in seen["filters"]
    assert IS_BASELINE_FILE_FILTER not in seen["filters"]


@pytest.mark.unit
def test_a_name_filter_the_operator_also_names_reaches_the_worker(
    tmp_path, monkeypatch
):
    """Control: the operator's own configuration names the same filter and the
    same file name, so the merged entry is theirs and is handed over."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source)
    scanner = _scanner_read_from_the_repository(
        context, [NAME_FILTER_OF_THE_REPOSITORY], NAME_FILTER_OF_THE_REPOSITORY
    )
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert seen["filters"].count(IS_BASELINE_FILE_FILTER) == 1


@pytest.mark.unit
def test_a_repository_config_cannot_add_a_name_filter_beside_the_operators(
    tmp_path, monkeypatch
):
    """The operator's configuration names the filter for ``vendored.baseline``;
    the repository's adds one for its own baseline. Naming the filter is not
    enough: the entry the repository wrote skips the file the repository chose,
    and only the operator's reaches the worker."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    operators = {"path": IS_BASELINE_FILE_FILTER, "filename": "vendored.baseline"}
    scanner = _scanner_read_from_the_repository(
        context, [operators, NAME_FILTER_OF_THE_REPOSITORY], operators
    )
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert [
        item.get("filename")
        for item in seen["entries"]
        if item.get("path") == IS_BASELINE_FILE_FILTER
    ] == ["vendored.baseline"]


@pytest.mark.unit
def test_a_repository_written_pattern_does_not_drop_the_baseline_from_the_scan(
    tmp_path, monkeypatch
):
    """The repository's committed config carries ``^\\.secrets\\.baseline$``.
    Read as the operator's it would run over every file and take the baseline
    out of the scan set. It is read as the baseline's: its other pattern still
    applies, and the baseline file is kept apart from both."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    (source / "kept.py").write_text("x = 1\n", encoding="utf-8")
    (source / "skipped.py").write_text("x = 2\n", encoding="utf-8")
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_read_from_the_repository(
        context,
        [
            {
                "path": SHOULD_EXCLUDE_FILE_FILTER,
                "pattern": [r"^\.secrets\.baseline$", r"^skipped\.py$"],
            }
        ],
    )
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert seen["names"] == [BASELINE_NAME, "kept.py"]


@pytest.mark.unit
def test_a_pattern_the_operator_also_names_still_drops_the_baseline(
    tmp_path, monkeypatch
):
    """Control: the operator's own configuration names the pattern that matches
    the baseline, so it is theirs and leaves the baseline out of the scan set."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    (source / "kept.py").write_text("x = 1\n", encoding="utf-8")
    _write_baseline(source)
    entry = {"path": SHOULD_EXCLUDE_FILE_FILTER, "pattern": [r"^\.secrets\.baseline$"]}
    scanner = _scanner_read_from_the_repository(context, [entry], entry)
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert seen["names"] == ["kept.py"]


@pytest.mark.unit
def test_one_entry_holding_both_writers_patterns_is_split_by_writer(
    tmp_path, monkeypatch
):
    """After the merge one ``should_exclude_file`` entry can hold a pattern of
    each writer. The operator's ``^tests/`` still drops its files, and the
    repository's ``^\\.secrets\\.baseline$`` still does not drop the baseline."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    (source / "tests").mkdir()
    (source / "tests" / "x.py").write_text("x = 3\n", encoding="utf-8")
    (source / "kept.py").write_text("x = 1\n", encoding="utf-8")
    _write_baseline(source)
    operators = {"path": SHOULD_EXCLUDE_FILE_FILTER, "pattern": ["^tests/"]}
    merged = {
        "path": SHOULD_EXCLUDE_FILE_FILTER,
        "pattern": ["^tests/", r"^\.secrets\.baseline$"],
    }
    scanner = _scanner_read_from_the_repository(context, [merged], operators)
    seen = _recording_worker(scanner, monkeypatch)

    scanner.scan(target=source, target_type="source")

    assert seen["names"] == [BASELINE_NAME, "kept.py"]


# --------------------------------------------------------------------------- #
# The operator's own name filter, and the advice that must not lead to one
# --------------------------------------------------------------------------- #

NOT_APPLIED = "plugins and filters were not applied"
VERIFICATION_NOT_LOADED_EITHER = (
    "The baseline's verification filter was not loaded either"
)
VERIFICATION_FILTER = (
    "detect_secrets.filters.common.is_ignored_due_to_verification_policies"
)
SEQUENTIAL_FILTER = "detect_secrets.filters.heuristic.is_sequential_string"

#: A form of "copy" (copy, copying, copies, copied), in any case. A clause that holds
#: one tells the operator to copy the baseline's list of filters, whether or not it
#: names ``filters_used`` or the option the filters are copied into, and the reader
#: reads it as a copy of every entry the baseline lists. It fails closed: on doubt it
#: assumes a copy, so advice that leads to the name filter in a wording nobody has
#: taught the reader turns the exact-set check red, where reading it as a list of
#: named filters let such a sentence pass as advice that never leads there.
COPIES_THE_BASELINES_FILTERS = re.compile(r"\bcop(?:y|ies|ied|ying)\b", re.IGNORECASE)
#: A filter the sentence names by its path.
NAMED_FILTER = re.compile(r"\bdetect_secrets(?:\.\w+)+")

#: The sentence as it was worded at 10eacc7b for a baseline that lists the running
#: default filters, and for one that does not: the controls of the reader below.
ADVICE_TO_COPY_THE_WHOLE_LIST = (
    f"{VERIFICATION_NOT_LOADED_EITHER}. To verify candidates with the configured "
    "plugins, name the verification filter in scan_settings.filters_used of your "
    "own settings; once any filter is listed there, detect-secrets' default "
    "filters no longer apply unless you list them too, and copying the baseline's "
    "whole filters_used keeps them. Verification runs only online, and it sends "
    "each candidate secret to the service that issued it."
)
ADVICE_TO_COPY_AND_LIST_THE_DEFAULTS = (
    f"{VERIFICATION_NOT_LOADED_EITHER}. To verify candidates with the configured "
    "plugins, name the verification filter in scan_settings.filters_used of your "
    "own settings; once any filter is listed there, detect-secrets' default "
    "filters no longer apply unless you list them too, and this baseline does not "
    "list all of them: when you copy its filters_used, list the default filters "
    "too. Verification runs only online, and it sends each candidate secret to the "
    "service that issued it."
)


def _default_filter_paths() -> list[str]:
    """The default filters detect-secrets runs while none is listed, less its two
    always-on ones, by path and sorted: the filters an operator who lists any
    filter has to list too to keep them."""
    from detect_secrets.settings import Settings

    paths = sorted(set(Settings().filters) - set(Settings.DEFAULT_FILTERS))
    assert SEQUENTIAL_FILTER in paths
    assert IS_BASELINE_FILE_FILTER not in paths
    return paths


def _the_advice_in(warning: str) -> str:
    """The sentence of a baseline warning that tells the operator of a pinned plugin
    list how to keep the baseline's verification filter, from its opening to the end
    of the warning. A warning without it fails the test: a reader that found
    nothing would otherwise go on with nothing."""
    assert VERIFICATION_NOT_LOADED_EITHER in warning, warning
    return warning[warning.index(VERIFICATION_NOT_LOADED_EITHER) :]


def _filters_the_operator_lists(
    advice: str, baseline_filters: list[dict]
) -> list[dict]:
    """The ``filters_used`` of an operator who does what *advice* says, read from
    the text alone.

    A text that holds any form of "copy" (copy, copying, copies or copied, in any
    case: ``COPIES_THE_BASELINES_FILTERS``) tells the operator to copy the
    baseline's ``filters_used``, whether or not it names the list, and means every
    entry of it: on doubt the reader assumes a copy. Otherwise, a filter the
    sentence names by its path, or as the verification filter, means the baseline's
    entry with that path, or a bare entry for a path the baseline does not list. An
    entry the sentence leaves out (``except its <path> entry``,
    ``LEFT_OUT_OF_THE_COPY``) is not among them: in a copy, one it leaves out after
    the first form of "copy"; otherwise, one it leaves out anywhere. A text with no
    form of "copy" that names no filter fails the test by an assertion: an operator
    who reads no instruction hands the worker nothing, and a test that went on from
    there would pass while the advice led somewhere it never checked.
    """
    copy = COPIES_THE_BASELINES_FILTERS.search(advice)
    if copy:
        left_out = set(LEFT_OUT_OF_THE_COPY.findall(advice[copy.start() :]))
        return [
            dict(entry) for entry in baseline_filters if entry["path"] not in left_out
        ]
    left_out = set(LEFT_OUT_OF_THE_COPY.findall(advice))
    wanted = [path for path in NAMED_FILTER.findall(advice) if path not in left_out]
    if "name the verification filter" in advice:
        wanted.append(VERIFICATION_FILTER)
    assert wanted, f"this advice names no filter and tells no copy: {advice!r}"
    by_path = {entry["path"]: entry for entry in baseline_filters}
    return [dict(by_path.get(path, {"path": path})) for path in dict.fromkeys(wanted)]


@pytest.mark.unit
@pytest.mark.parametrize(
    "advice",
    [ADVICE_TO_COPY_THE_WHOLE_LIST, ADVICE_TO_COPY_AND_LIST_THE_DEFAULTS],
    ids=["copy-the-whole-list", "copy-and-list-the-defaults"],
)
def test_the_reader_of_the_advice_takes_every_entry_when_told_to_copy_the_list(advice):
    """Control for the reader the cells below use: a sentence that tells the
    operator to copy the baseline's ``filters_used``, in either of the ways the
    advice said it at 10eacc7b, leaves the operator with every entry of it, the
    name filter among them.

    Control: green at 10eacc7b and after."""
    baseline = [
        {"path": SEQUENTIAL_FILTER},
        {"path": VERIFICATION_FILTER, "min_level": 2},
        dict(SKIP_BY_NAME),
    ]

    assert _filters_the_operator_lists(advice, baseline) == baseline


@pytest.mark.unit
def test_the_reader_of_the_advice_takes_the_filters_the_sentence_names():
    """Control: a sentence that names filters leaves the operator with those and no
    other: the baseline's entry for a path it lists, the verification filter
    (named as such) with its level, and a bare entry for a default filter the
    baseline does not list. The name filter the baseline lists is not among them.

    Control: green at 10eacc7b and after."""
    advice = (
        f"{VERIFICATION_NOT_LOADED_EITHER}. To verify, name the verification filter "
        "in scan_settings.filters_used of your own settings; list them too: "
        f"{SEQUENTIAL_FILTER}, detect_secrets.filters.heuristic.is_lock_file. "
        "Verification runs only online."
    )
    baseline = [
        {"path": SEQUENTIAL_FILTER, "marker": "listed"},
        {"path": VERIFICATION_FILTER, "min_level": 2},
        dict(SKIP_BY_NAME),
    ]

    assert _filters_the_operator_lists(advice, baseline) == [
        {"path": SEQUENTIAL_FILTER, "marker": "listed"},
        {"path": "detect_secrets.filters.heuristic.is_lock_file"},
        {"path": VERIFICATION_FILTER, "min_level": 2},
    ]


@pytest.mark.unit
def test_the_reader_of_the_advice_fails_on_a_text_it_cannot_read():
    """Control: a sentence that names no filter and tells no copy fails by an
    assertion, so a cell that reads the advice can never pass by reading nothing.

    Control: green at 10eacc7b and after."""
    with pytest.raises(AssertionError):
        _filters_the_operator_lists(
            f"{VERIFICATION_NOT_LOADED_EITHER}. Nothing is advised.", [SKIP_BY_NAME]
        )
    with pytest.raises(AssertionError):
        _the_advice_in("A warning that holds no such sentence.")


#: The sentence for an operator whose plugin list took precedence, worded as the scan
#: words it (it names the filters and tells no copy), with one more clause that tells
#: the operator to copy the rest of the baseline's ``filters_used``.
ADVICE_TO_NAME_THEN_COPY_THE_REST = (
    f"{VERIFICATION_NOT_LOADED_EITHER}. To verify candidates with the configured "
    "plugins, name the verification filter in scan_settings.filters_used of your "
    "own settings; once any filter is listed there, detect-secrets' default "
    f"filters no longer apply unless you list them too: {SEQUENTIAL_FILTER}. "
    "Verification runs only online, and it sends each candidate secret to the "
    "service that issued it, and copy the rest of its filters_used."
)
#: The same sentence with a copy that leaves the name filter out of it, in the form
#: the exclusion advice words it (``except its <path> entry``).
ADVICE_TO_COPY_EXCEPT_THE_NAME_FILTER = (
    f"{VERIFICATION_NOT_LOADED_EITHER}. To verify candidates with the configured "
    "plugins, name the verification filter in scan_settings.filters_used of your "
    "own settings; once any filter is listed there, detect-secrets' default "
    "filters no longer apply unless you list them too, and when you copy its "
    f"filters_used, except its {IS_BASELINE_FILE_FILTER} entry, the copy keeps "
    "them. Verification runs only online, and it sends each candidate secret to "
    "the service that issued it."
)
#: A sentence that names the filters to list and leaves one of them out, with no
#: instruction to copy.
ADVICE_TO_LIST_THE_FILTERS_EXCEPT_THE_NAME_FILTER = (
    f"{VERIFICATION_NOT_LOADED_EITHER}. To verify, name the verification filter in "
    "scan_settings.filters_used of your own settings and list the filters the "
    f"baseline runs: {SEQUENTIAL_FILTER}, and every other, except its "
    f"{IS_BASELINE_FILE_FILTER} entry. Verification runs only online."
)
#: What a baseline written by ``detect-secrets scan --baseline`` lists: a default
#: filter, the verification filter with its level, and the name filter.
THE_BASELINE_THE_ADVICE_IS_READ_AGAINST = [
    {"path": SEQUENTIAL_FILTER},
    {"path": VERIFICATION_FILTER, "min_level": 2},
    dict(SKIP_BY_NAME),
]


@pytest.mark.unit
def test_the_reader_of_the_advice_reads_any_clause_that_copies_filters_used_as_a_copy():
    """A sentence that tells the operator to copy the baseline's ``filters_used``,
    in whatever words, leaves the operator with every entry of it, the name filter
    among them. The reader took only the two phrasings the advice used at 10eacc7b
    (``copy its filters_used``, ``copying the baseline's whole filters_used``) and
    read every other copy clause as a list of named filters, so a sentence that
    ended "and copy the rest of its filters_used" read as advice that never leads to
    the name filter, and the exact-set check of the verification advice would have
    passed it. Fail closed: a clause with any form of "copy", in any case, is a copy.

    Red at b186dcfb: the reader returns the sequential filter and the verification
    filter, which the sentence names, where a copy returns the name filter as well."""
    baseline = THE_BASELINE_THE_ADVICE_IS_READ_AGAINST

    assert (
        _filters_the_operator_lists(ADVICE_TO_NAME_THEN_COPY_THE_REST, baseline)
        == baseline
    )


@pytest.mark.unit
def test_the_reader_of_the_advice_leaves_out_the_entry_a_copy_clause_excepts():
    """A copy clause that leaves an entry out (``except its <path> entry``, the form
    the exclusion advice uses) leaves the operator with every entry but that one.
    The reader took the whole list for any copy clause, so correct advice that
    wording would turn the exact-set check of the verification advice red.

    Red at b186dcfb: the reader returns every entry of the baseline, the name
    filter among them, where the sentence leaves it out."""
    baseline = THE_BASELINE_THE_ADVICE_IS_READ_AGAINST

    assert _filters_the_operator_lists(
        ADVICE_TO_COPY_EXCEPT_THE_NAME_FILTER, baseline
    ) == [{"path": SEQUENTIAL_FILTER}, {"path": VERIFICATION_FILTER, "min_level": 2}]


@pytest.mark.unit
def test_the_reader_of_the_advice_leaves_out_the_entry_a_list_of_filters_excepts():
    """The entry a sentence leaves out is out of the result in the other branch too,
    where the sentence names the filters to list and tells no copy: the path it names
    in its ``except its <path> entry`` is a filter it says not to list.

    Red at b186dcfb: the reader adds the name filter, which the sentence names only
    to leave it out."""
    baseline = THE_BASELINE_THE_ADVICE_IS_READ_AGAINST

    assert _filters_the_operator_lists(
        ADVICE_TO_LIST_THE_FILTERS_EXCEPT_THE_NAME_FILTER, baseline
    ) == [{"path": SEQUENTIAL_FILTER}, {"path": VERIFICATION_FILTER, "min_level": 2}]


#: The start of a sentence for an operator whose plugin list took precedence, as the
#: scan words it up to the filters to list: it names filters and tells no copy. Each
#: cell below adds one clause that holds a form of "copy".
ADVICE_THAT_NAMES_THE_FILTERS_TO_LIST = (
    f"{VERIFICATION_NOT_LOADED_EITHER}. To verify candidates with the configured "
    "plugins, name the verification filter in scan_settings.filters_used of your "
    "own settings; once any filter is listed there, detect-secrets' default "
    f"filters no longer apply unless you list them too: {SEQUENTIAL_FILTER}."
)


@pytest.mark.unit
@pytest.mark.parametrize(
    "clause",
    [
        pytest.param(
            "Copy the rest of its filters_used.",
            id="a-sentence-that-starts-with-a-capital-copy",
        ),
        pytest.param(
            "An operator who copies the baseline's filters_used keeps the rest.",
            id="copies",
        ),
        pytest.param(
            "An operator who copied the baseline's filters_used keeps the rest.",
            id="copied",
        ),
        pytest.param(
            "You can copy the rest into scan_settings.filters_used.",
            id="a-copy-into-the-dotted-option-name",
        ),
        pytest.param(
            "You can copy its exclusions into your settings.",
            id="a-copy-that-never-names-filters-used",
        ),
    ],
)
def test_the_reader_of_the_advice_reads_any_form_of_copy_as_a_copy(clause):
    """A clause that holds a form of "copy" (copy, copies, copied or copying, in any
    case) tells the operator to copy the baseline's ``filters_used``, whether or not it
    names the list, and leaves the operator with every entry of it, the name filter
    among them. The reader took five spellings for no copy: a sentence that starts with
    a capital ``Copy``, ``copies``, ``copied``, a copy into the dotted option name
    ``scan_settings.filters_used`` (the dot ended the clause before the reader reached
    ``filters_used``), and a copy that never names ``filters_used``. Fail closed: on
    doubt the reader assumes a copy, so advice that leads to the name filter turns the
    exact-set check of the verification advice red and not green.

    Red at 8f612882: the reader returns the sequential filter and the verification
    filter, which the sentence names, where a copy returns the name filter as well."""
    advice = (
        f"{ADVICE_THAT_NAMES_THE_FILTERS_TO_LIST} {clause} "
        "Verification runs only online."
    )
    baseline = THE_BASELINE_THE_ADVICE_IS_READ_AGAINST

    assert _filters_the_operator_lists(advice, baseline) == baseline


#: The advice for keeping a baseline's exclusions: the instruction to copy the
#: entries of the baseline's ``filters_used``, and an entry the sentence leaves out
#: of that copy, by its path (``except its <path> entry``).
COPIES_THE_ENTRIES_YOU_RELY_ON = re.compile(
    r"\bcopy the entries you rely on from its filters_used\b"
)
LEFT_OUT_OF_THE_COPY = re.compile(r"\bexcept its (detect_secrets(?:\.\w+)+) entry\b")
#: The sentence as it was worded at a5a3a352, which leaves no entry out of the copy:
#: a control of the reader below.
ADVICE_TO_COPY_EVERY_ENTRY = (
    "To keep a baseline's exclusions without naming it, copy the entries you rely on "
    "from its filters_used into scan_settings.filters_used; once any filter is "
    "listed there, detect-secrets' default filters no longer apply unless you list "
    "them too."
)
#: The same sentence with the entry it leaves out of the copy, and what that entry
#: would skip.
ADVICE_TO_COPY_BUT_THE_NAME_FILTER = (
    "To keep a baseline's exclusions without naming it, copy the entries you rely on "
    "from its filters_used into scan_settings.filters_used, except its "
    f"{IS_BASELINE_FILE_FILTER} entry, which would skip every file in the scanned "
    "tree whose base name is the filename it records (no file at all when that "
    "filename has a directory part); once any filter is listed there, "
    "detect-secrets' default filters no longer apply unless you list them too."
)
#: An exclusion a baseline can list that the scan does not run while the operator
#: lists no filter: it is not one of detect-secrets' default filters.
EXCLUDE_A_VALUE = {
    "path": "detect_secrets.filters.regex.should_exclude_secret",
    "pattern": ["^never-a-listed-value$"],
}


def _filters_the_operator_copies(
    warning: str, baseline_filters: list[dict]
) -> list[dict]:
    """The ``filters_used`` of an operator who does what the advice for keeping the
    baseline's exclusions says, read from the text alone: every entry of the
    baseline's ``filters_used``, less each entry the advice says to leave out of the
    copy, by its path.

    A text that does not tell the operator to copy fails the test by an assertion:
    an operator who reads no instruction copies nothing, and a test that went on
    from there would pass while the advice led somewhere it never checked.
    """
    found = COPIES_THE_ENTRIES_YOU_RELY_ON.search(warning)
    assert found, f"this text tells the operator to copy nothing: {warning!r}"
    left_out = set(LEFT_OUT_OF_THE_COPY.findall(warning[found.start() :]))
    return [dict(entry) for entry in baseline_filters if entry["path"] not in left_out]


@pytest.mark.unit
def test_the_exclusion_advice_reader_leaves_out_what_the_sentence_names():
    """Control for the reader the cell below uses: a sentence that tells the operator
    to copy the baseline's ``filters_used`` leaves the operator with every entry of
    it, and a sentence that names an entry to leave out of the copy, by its path,
    leaves the operator with every entry but that one.

    Control: green at a5a3a352 and after."""
    baseline = [dict(EXCLUDE_A_VALUE), dict(SKIP_BY_NAME), dict(UUID_FILTER)]

    assert (
        _filters_the_operator_copies(ADVICE_TO_COPY_EVERY_ENTRY, baseline) == baseline
    )
    assert _filters_the_operator_copies(
        ADVICE_TO_COPY_BUT_THE_NAME_FILTER, baseline
    ) == [dict(EXCLUDE_A_VALUE), dict(UUID_FILTER)]


@pytest.mark.unit
def test_the_exclusion_advice_reader_fails_on_a_text_it_cannot_read():
    """Control: a text that does not tell the operator to copy fails by an assertion,
    so a cell that reads the advice can never pass by reading nothing.

    Control: green at a5a3a352 and after."""
    with pytest.raises(AssertionError):
        _filters_the_operator_copies("Nothing is advised.", [SKIP_BY_NAME])


def _scanner_over_the_operators_baseline(
    tmp_path: Path, baseline: Path, filters: list[dict]
) -> DetectSecretsScanner:
    """A scanner for the tree under ``tmp_path/src`` that names *baseline*, which sits
    outside it, and whose own settings pin ``JwtTokenDetector`` and list *filters*.
    Each call builds its own context."""
    settings = DetectSecretsScanSettings(
        plugins_used=[DetectSecretsScanSettingsPluginsUsed(name="JwtTokenDetector")],
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(**entry) for entry in filters
        ],
    )
    return DetectSecretsScanner(
        context=PluginContext(
            source_dir=tmp_path / "src",
            output_dir=tmp_path / "out",
            work_dir=tmp_path / "out" / "converted",
            config=get_default_config(),
        ),
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(
                baseline_file=str(baseline), scan_settings=settings
            )
        ),
    )


def _recording_worker_by_path(scanner, monkeypatch) -> dict:
    """``_recording_worker``, and the files the worker was handed by their path
    from the scan root under ``seen["paths"]``: the names alone cannot tell the
    tree's root ``.secrets.baseline`` from one in a directory."""
    seen = _recording_worker(scanner, monkeypatch)
    recorded = type(scanner)._scan_in_worker

    def scanned(self, **kwargs):
        root = self._secrets_collection.root
        seen["paths"] = sorted(
            Path(os.path.relpath(path, root)).as_posix()
            for path in kwargs["scan_paths"]
        )
        return recorded(self, **kwargs)

    monkeypatch.setattr(type(scanner), "_scan_in_worker", scanned)
    return seen


@pytest.mark.unit
@pytest.mark.parametrize(
    "listed_defaults",
    ["every-default", "one-default"],
    ids=["a-baseline-that-lists-the-running-defaults", "a-baseline-that-lists-one"],
)
def test_an_operator_who_follows_the_verification_advice_does_not_skip_the_trees_baseline(
    tmp_path, monkeypatch, capture, listed_defaults
):
    """The operator's own baseline is an updated one: it lists default filters, the
    verification filter and ``is_baseline_file`` naming ``.secrets.baseline``, and
    the operator's plugin list took precedence over it. The warning says how to
    keep the verification filter, and the operator does what it says. What they
    list is handed to the worker as their own, and an ``is_baseline_file`` entry
    among it skips every file named ``.secrets.baseline`` in the scanned tree,
    where the repository's own file holds a key unread. So the advice has to lead
    to the verification filter and the default filters and to no name filter.

    The operator's list is built from the advice this test's scanner logged
    (``_filters_the_operator_lists``), which fails on a text it cannot read.

    Red at 10eacc7b: the advice tells the operator to copy the baseline's
    ``filters_used``, so the filters handed to the worker include
    ``is_baseline_file`` naming ``.secrets.baseline``, and the scan would skip the
    tree's own file of that name."""
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    defaults = _default_filter_paths()
    baseline_filters = [
        *(
            [{"path": path} for path in defaults]
            if listed_defaults == "every-default"
            else [{"path": SEQUENTIAL_FILTER}]
        ),
        {"path": VERIFICATION_FILTER, "min_level": 2},
        dict(SKIP_BY_NAME),
    ]
    operator = tmp_path / "operator.baseline"
    _write_baseline(source, filters_used=baseline_filters, path=operator)

    # The scanner that logs the advice: the baseline is the operator's, and the
    # plugin list they pinned took precedence over it.
    advising = _scanner_over_the_operators_baseline(tmp_path, operator, [])
    assert advising._baseline_entries_trusted() is True
    logged = [
        record.getMessage()
        for record in capture.records
        if record.levelno == logging.WARNING and NOT_APPLIED in record.getMessage()
    ]
    assert len(logged) == 1, logged
    listed = _filters_the_operator_lists(_the_advice_in(logged[0]), baseline_filters)

    scanner = _scanner_over_the_operators_baseline(tmp_path, operator, listed)
    seen = _recording_worker(scanner, monkeypatch)
    scanner.scan(target=source, target_type="source")

    # The filters the worker is handed are the verification filter and the default
    # filters, and none that skips a file by name: the filter skips every file whose
    # base name is its filename, so no scanned file may carry one.
    skipped_by_name = {
        entry.get("filename")
        for entry in seen["entries"]
        if entry.get("path") == IS_BASELINE_FILE_FILTER
    }
    assert skipped_by_name.isdisjoint(seen["names"]), skipped_by_name
    assert IS_BASELINE_FILE_FILTER not in seen["filters"]
    assert sorted(seen["filters"]) == sorted([*defaults, VERIFICATION_FILTER])
    assert BASELINE_NAME in seen["names"]


@pytest.mark.unit
def test_an_operator_who_follows_the_exclusion_advice_does_not_skip_the_trees_baseline(
    tmp_path, monkeypatch, capture
):
    """The operator's own baseline is an updated one: it lists an exclusion the scan
    does not run and ``is_baseline_file`` naming ``.secrets.baseline``, and the
    operator's plugin list took precedence over it. The warning says how to keep the
    baseline's exclusions, and the operator does what it says. What they copy is
    handed to the worker as their own, and an ``is_baseline_file`` entry among it
    skips every file named ``.secrets.baseline`` in the scanned tree, where the
    repository's own file holds a key unread. So the advice has to lead to the
    exclusion and to no name filter.

    The operator's list is built from the warning this test's scanner logged
    (``_filters_the_operator_copies``), which fails on a text it cannot read.

    Red at a5a3a352: the advice tells the operator to copy the entries they rely on
    and names none to leave out, so the filters handed to the worker include
    ``is_baseline_file`` naming ``.secrets.baseline`` (``{'.secrets.baseline'}``
    is the set of names it skips), and the scan would skip the tree's own file of
    that name."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    baseline_filters = [dict(EXCLUDE_A_VALUE), dict(SKIP_BY_NAME)]
    operator = tmp_path / "operator.baseline"
    _write_baseline(source, filters_used=baseline_filters, path=operator)

    # The scanner that logs the advice: the baseline is the operator's, and the
    # plugin list they pinned took precedence over it.
    advising = _scanner_over_the_operators_baseline(tmp_path, operator, [])
    assert advising._baseline_entries_trusted() is True
    logged = [
        record.getMessage()
        for record in capture.records
        if record.levelno == logging.WARNING and NOT_APPLIED in record.getMessage()
    ]
    assert len(logged) == 1, logged
    listed = _filters_the_operator_copies(logged[0], baseline_filters)

    scanner = _scanner_over_the_operators_baseline(tmp_path, operator, listed)
    seen = _recording_worker(scanner, monkeypatch)
    scanner.scan(target=source, target_type="source")

    # The filters the worker is handed are the exclusion alone, and none that skips
    # a file by name: the filter skips every file whose base name is its filename,
    # so no scanned file may carry one.
    skipped_by_name = {
        entry.get("filename")
        for entry in seen["entries"]
        if entry.get("path") == IS_BASELINE_FILE_FILTER
    }
    assert skipped_by_name.isdisjoint(seen["names"]), skipped_by_name
    assert IS_BASELINE_FILE_FILTER not in seen["filters"]
    assert seen["filters"] == [EXCLUDE_A_VALUE["path"]]
    assert BASELINE_NAME in seen["names"]


def _name_filter_records(caplog) -> list[logging.LogRecord]:
    """The WARNING records that name the ``is_baseline_file`` filter."""
    return [
        record
        for record in caplog.records
        if record.levelno == logging.WARNING
        and IS_BASELINE_FILE_FILTER in record.getMessage()
    ]


def _name_filter_warnings(caplog) -> list[str]:
    """The WARNING lines that name the ``is_baseline_file`` filter."""
    return [record.getMessage() for record in _name_filter_records(caplog)]


#: What the line adds when the entry is the only filter this scan keeps from the
#: operator's ``scan_settings.filters_used``: while it is, detect-secrets' default
#: filters no longer apply unless they are listed too. The clause says "keeps" and
#: not "lists", because the scan leaves out a filter the operator listed when its own
#: rules say so (the verification filter offline, a word list it cannot load), so one
#: entry can be all that is left of two. The line does not promise that removing the
#: entry brings the default filters back, because that is not always so. A list that
#: is empty is left out of what the worker is handed, and detect-secrets keeps its
#: default filters; but when the operator's own baseline, which the scan applies,
#: lists this filter too, its entry takes the list's place once the operator's is
#: gone, the hand-on leaves it out as not the operator's, and the worker is handed an
#: empty list, which keeps only the two filters detect-secrets always runs.
WHILE_IT_IS_THE_ONLY_FILTER = (
    " While it is the only filter this scan keeps from your "
    "scan_settings.filters_used, detect-secrets' default filters no longer apply "
    "unless you list them too."
)
#: What removing the last name filter entry makes apply: the entry before it. When
#: that entry has no filename (missing or null: the scan hands the worker the entry
#: without one, and detect-secrets reads it with no default, so it cannot run it),
#: or its filename is empty or not text (which no file's base name equals), the
#: line says so in place of "the one before it".
THE_ONE_BEFORE_IT = "the one before it apply instead"
AN_ENTRY_WITH_NO_FILENAME = (
    "an entry with no filename apply, which detect-secrets cannot run: it needs "
    "the filename"
)
AN_ENTRY_THAT_NAMES_NO_FILE = (
    "an entry whose filename is empty or not text apply, which skips no file"
)


def _warning_opening(filename: str) -> str:
    """The first sentence of the line the scan logs for the operator's own name
    filter: the filter it hands the worker, and the filename it carries."""
    return (
        f"The scan hands the detect-secrets worker the {IS_BASELINE_FILE_FILTER} "
        f"filter from your scan_settings.filters_used, with filename {filename}. "
    )


def _this_entry_replaces_the_earlier_ones(
    earlier: tuple[str, ...],
    *,
    unnamed: int = 0,
    applies: str = THE_ONE_BEFORE_IT,
) -> str:
    """What the line says when the operator's settings hold more than one name
    filter entry: detect-secrets applies only the last, which replaces the earlier
    ones, and removing it makes the one before it apply.

    *earlier* holds the filenames of the earlier entries that have one as non-empty
    text, which the line names, and *unnamed* counts the earlier entries that have
    not. The line states that count only beside a named entry: with *earlier* empty
    it names none and counts none, whatever *unnamed* is. *applies* is what
    removing the entry makes apply: the entry before it, unless that entry has no
    filename that is text (``AN_ENTRY_WITH_NO_FILENAME``,
    ``AN_ENTRY_THAT_NAMES_NO_FILE``).
    """
    replaced = f", with filenames {', '.join(earlier)}" if earlier else ""
    if earlier and unnamed:
        replaced += f", and {unnamed} without a file name"
    return (
        " detect-secrets applies only the last entry of a filter, and this one "
        f"replaces the earlier ones{replaced}; removing it makes {applies}."
    )


def _warning_for_a_file_name(
    filename: str,
    *,
    earlier: tuple[str, ...] = (),
    only_filter: bool = True,
    unnamed: int = 0,
    applies: str = THE_ONE_BEFORE_IT,
) -> str:
    """The line the scan logs when it hands the worker the operator's own name
    filter and its filename is a file name: the filter skips every file of that
    name in the scanned tree.

    *earlier* holds the filenames of the entries before it that have one as
    non-empty text, which detect-secrets replaces with it, and *unnamed* counts the
    entries before it that have none, a count the line states only beside a named
    entry; *applies* says what removing it makes apply (see
    ``_this_entry_replaces_the_earlier_ones``). With no entry before it, the line
    ends with the hint to remove the entry, and, when *only_filter* is true (the
    entry is the only filter in the operator's settings), with what the entry does
    to the default filters. With some, *only_filter* is not read: other entries are
    listed.
    """
    effect = (
        "detect-secrets compares the base name of every scanned file with that "
        f"filename, so the filter skips every file named {filename}, wherever it "
        "sits in the scanned tree"
    )
    if earlier or unnamed:
        ending = "." + _this_entry_replaces_the_earlier_ones(
            earlier, unnamed=unnamed, applies=applies
        )
    else:
        ending = (
            ". Remove the entry if you do not mean to leave those files out of the "
            "scan."
        )
        if only_filter:
            ending += WHILE_IT_IS_THE_ONLY_FILTER
    return f"{_warning_opening(filename)}{effect}{ending}"


def _warning_for_a_path(
    filename: str,
    *,
    earlier: tuple[str, ...] = (),
    only_filter: bool = True,
    unnamed: int = 0,
    applies: str = THE_ONE_BEFORE_IT,
) -> str:
    """The line the scan logs when the filename of the operator's own name filter
    has a directory part: no base name equals it, so the filter skips no file.
    *earlier*, *only_filter*, *unnamed* and *applies* are read as
    ``_warning_for_a_file_name`` reads them."""
    effect = (
        "detect-secrets compares only the base name of each scanned file with that "
        "filename, and a base name has no directory part, so this entry skips no "
        "file"
    )
    if earlier or unnamed:
        ending = "." + _this_entry_replaces_the_earlier_ones(
            earlier, unnamed=unnamed, applies=applies
        )
    else:
        ending = " and can be removed."
        if only_filter:
            ending += WHILE_IT_IS_THE_ONLY_FILTER
    return f"{_warning_opening(filename)}{effect}{ending}"


def _warning_for_a_name_no_file_has(described: str) -> str:
    """The line the scan logs when the filename of the operator's own name filter is
    one that no scanned file has as its base name (empty, ``.`` or ``..``): the
    filter skips no file, and the entry can be removed. *described* is how the
    opening names the filename: ``filename .`` for a dot, and ``an empty filename``
    for an empty one, which printed bare would leave a gap in the sentence."""
    effect = (
        "detect-secrets compares only the base name of each scanned file with that "
        "filename, and no scanned file has that base name, so this entry skips no "
        "file"
    )
    return (
        "The scan hands the detect-secrets worker the "
        f"{IS_BASELINE_FILE_FILTER} filter from your scan_settings.filters_used, "
        f"with {described}. {effect} and can be removed.{WHILE_IT_IS_THE_ONLY_FILTER}"
    )


def _warning_beside_an_entry_the_repository_wrote(
    filename: str, *, earlier: tuple[str, ...] = ()
) -> str:
    """The line the scan logs for the operator's last name filter entry when the
    configuration was also read from files of the scanned repository, and an earlier
    entry is handed on beside it. It says that the last entry replaces the earlier
    ones and stops there: an entry a repository file wrote is handed on only while
    the operator's own settings name its filter (and its filename, when it has one),
    so removing the last entry can leave the earlier one out too, and the line does
    not say what applies then. *earlier* holds the filenames of the earlier entries
    that have one as text, which the line names."""
    effect = (
        "detect-secrets compares the base name of every scanned file with that "
        f"filename, so the filter skips every file named {filename}, wherever it "
        "sits in the scanned tree"
    )
    replaced = f", with filenames {', '.join(earlier)}" if earlier else ""
    return (
        f"{_warning_opening(filename)}{effect}. detect-secrets applies only the last "
        f"entry of a filter, and this one replaces the earlier ones{replaced}."
    )


#: What the scan refuses with, before it starts the worker, when the last
#: ``is_baseline_file`` entry it would hand on has no ``filename`` (missing, or
#: null, which the dump leaves out): detect-secrets reads the filename with no
#: default, so it cannot run the entry. The text names the filter and holds no value.
#: It starts with the scanner's own ``<class> failed: ``, which ``scan`` puts before
#: every error raised inside it, the refusal of an empty plugin list included.
REFUSAL_OF_A_NAME_FILTER_WITH_NO_FILENAME = (
    "DetectSecretsScanner failed: "
    f"The {IS_BASELINE_FILE_FILTER} entry in "
    "scanners.detect-secrets.options.scan_settings.filters_used has no filename, and "
    "detect-secrets cannot run that entry without one. Give the entry a filename, or "
    "remove it."
)


def _the_refusal(scanner: DetectSecretsScanner, source: Path) -> str | None:
    """The text the scan of *source* refuses with, or None when it does not refuse."""
    try:
        scanner.scan(target=source, target_type="source")
    except ScannerError as refusal:
        return str(refusal)
    return None


def _scanner_with_own_name_filters(
    context: PluginContext, *filenames: str
) -> DetectSecretsScanner:
    """A scanner whose own settings hold an ``is_baseline_file`` entry for each of
    *filenames*, in order."""
    settings = DetectSecretsScanSettings(
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(
                path=IS_BASELINE_FILE_FILTER, filename=filename
            )
            for filename in filenames
        ]
    )
    return DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(scan_settings=settings)
        ),
    )


def _name_filter(**parameters) -> dict:
    """An ``is_baseline_file`` entry as the operator writes it: with a ``filename``,
    with ``filename=None`` (a null), or with the key left out."""
    return {"path": IS_BASELINE_FILE_FILTER, **parameters}


def _scanner_with_own_filter_entries(
    context: PluginContext, entries: list[dict]
) -> DetectSecretsScanner:
    """A scanner whose own settings hold *entries*, in order, as they are written."""
    settings = DetectSecretsScanSettings(
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(**entry) for entry in entries
        ]
    )
    return DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(scan_settings=settings)
        ),
    )


def _name_filters_handed_on(seen: dict) -> list:
    """The ``filename`` of each ``is_baseline_file`` entry the worker was handed."""
    return [
        item.get("filename")
        for item in seen["entries"]
        if item.get("path") == IS_BASELINE_FILE_FILTER
    ]


@pytest.mark.unit
@pytest.mark.parametrize(
    "filename",
    ["vendored.baseline", BASELINE_NAME],
    ids=["a-file-name", "the-trees-own-baseline-name"],
)
def test_the_operators_own_name_filter_is_handed_on_with_one_warning(
    tmp_path, monkeypatch, capture, filename
):
    """The filter in the operator's own settings is theirs to use, and the scan
    hands it to the worker as written. detect-secrets compares each scanned file's
    base name with its filename and skips the file on a match, so the entry skips
    every file of that name in the scanned tree, the repository's own
    ``.secrets.baseline`` among them when that is the name. The scan says so in one
    WARNING that names the filter and the filename and what the filter does with
    it. It warns and does not refuse: the entry is handed on exactly as before. The
    entry is the only filter in the operator's settings, so the line also says that
    detect-secrets' default filters no longer apply while it is, unless they are
    listed too, and does not promise that removing it brings them back.

    Red at 10eacc7b: no WARNING is logged for the entry (an empty list where one
    line is expected). Red at a5a3a352: the line ends after the hint to remove the
    entry, with no sentence on the default filters. Red at e3ced6bf: the line ends
    "...unless you list them too, and removing it brings them back.", which the
    expected line does not say. Red at b186dcfb: the line says "While it is the only
    filter listed in scan_settings.filters_used", where the expected line says
    "While it is the only filter this scan keeps from your
    scan_settings.filters_used"."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_name_filters(context, filename)
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == [filename]
    assert _name_filter_warnings(capture) == [_warning_for_a_file_name(filename)]


@pytest.mark.unit
def test_a_name_filter_with_a_directory_part_is_warned_of_as_skipping_nothing(
    tmp_path, monkeypatch, capture
):
    """detect-secrets compares only the base name of each scanned file with the
    filename, and a base name has no directory part, so an entry whose filename
    has one (``.ash/.secrets.baseline``) skips no file. The line says that, and not
    that it skips files of that name. The entry is still handed on as written, and
    being the only filter in the operator's settings the line also says that
    detect-secrets' default filters no longer apply while it is, unless they are
    listed too.

    Red at 10eacc7b: no WARNING is logged for the entry (an empty list where one
    line is expected). Red at a5a3a352: the line ends after "can be removed.", with
    no sentence on the default filters. Red at e3ced6bf: the line ends "...unless
    you list them too, and removing it brings them back.", which the expected line
    does not say. Red at b186dcfb: the line says "While it is the only filter listed
    in scan_settings.filters_used", where the expected line says "While it is the
    only filter this scan keeps from your scan_settings.filters_used"."""
    filename = f".ash/{BASELINE_NAME}"
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_name_filters(context, filename)
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == [filename]
    assert _name_filter_warnings(capture) == [_warning_for_a_path(filename)]


@pytest.mark.unit
def test_the_name_filter_warning_is_given_once_per_scanner_for_the_entry_that_runs(
    tmp_path, monkeypatch, capture
):
    """The scan runs once per target, and the scanner has said it already. With two
    name filter entries in the operator's settings both are handed on, and
    detect-secrets keeps the last entry of a path (``configure_filters``), so only
    that entry skips files, and it is the one the line leads with. The line names
    the first entry too, as replaced by the last, and says that removing the last
    makes the first apply: it does not say the last can simply be removed.

    Red at 10eacc7b: no WARNING is logged for the entry (an empty list where one
    line is expected). Red at a5a3a352: the line is about the last entry alone and
    ends "Remove the entry if you do not mean to leave those files out of the
    scan.", with no word of the first."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_name_filters(
        context, "first.baseline", "second.baseline"
    )
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")
    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == ["first.baseline", "second.baseline"]
    assert _name_filter_warnings(capture) == [
        _warning_for_a_file_name("second.baseline", earlier=("first.baseline",))
    ]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("filenames", "expected"),
    [
        pytest.param(
            (BASELINE_NAME, f".ash/{BASELINE_NAME}"),
            _warning_for_a_path(f".ash/{BASELINE_NAME}", earlier=(BASELINE_NAME,)),
            id="a-path-after-a-file-name",
        ),
        pytest.param(
            ("alpha.baseline", "bravo.baseline", "charlie.baseline"),
            _warning_for_a_file_name(
                "charlie.baseline", earlier=("alpha.baseline", "bravo.baseline")
            ),
            id="three-file-names",
        ),
    ],
)
def test_a_name_filter_that_replaces_earlier_ones_says_what_removing_it_does(
    tmp_path, monkeypatch, capture, filenames, expected
):
    """detect-secrets keeps the last entry of a filter path, so with several name
    filter entries only the last runs, and removing it makes the one before it run.
    The line is about the last entry, names the earlier ones as replaced by it, and
    says that removing it makes the one before it apply. It does not say the entry
    can be removed, which is false when an earlier entry names a file name: with
    ``.secrets.baseline`` before ``.ash/.secrets.baseline`` the last skips no file,
    and without it the first skips every ``.secrets.baseline`` in the tree. Every
    entry is still handed on as written, in order.

    Red at a5a3a352: the line is about the last entry alone, says it can be removed
    (or to remove it), and names no earlier entry."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_name_filters(context, *filenames)
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == list(filenames)
    assert _name_filter_warnings(capture) == [expected]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("entries", "expected"),
    [
        pytest.param(
            [_name_filter(), _name_filter(filename="second.baseline")],
            _warning_for_a_file_name(
                "second.baseline", unnamed=1, applies=AN_ENTRY_WITH_NO_FILENAME
            ),
            id="an-entry-with-no-filename-key",
        ),
        pytest.param(
            [_name_filter(filename=None), _name_filter(filename="second.baseline")],
            _warning_for_a_file_name(
                "second.baseline", unnamed=1, applies=AN_ENTRY_WITH_NO_FILENAME
            ),
            id="an-entry-with-a-null-filename",
        ),
        pytest.param(
            [_name_filter(filename=""), _name_filter(filename="second.baseline")],
            _warning_for_a_file_name(
                "second.baseline", unnamed=1, applies=AN_ENTRY_THAT_NAMES_NO_FILE
            ),
            id="an-entry-with-an-empty-filename",
        ),
        pytest.param(
            [_name_filter(), _name_filter(filename=f".ash/{BASELINE_NAME}")],
            _warning_for_a_path(
                f".ash/{BASELINE_NAME}", unnamed=1, applies=AN_ENTRY_WITH_NO_FILENAME
            ),
            id="a-path-after-an-entry-with-no-filename",
        ),
        pytest.param(
            [
                _name_filter(filename="first.baseline"),
                _name_filter(),
                _name_filter(filename="third.baseline"),
            ],
            _warning_for_a_file_name(
                "third.baseline",
                earlier=("first.baseline",),
                unnamed=1,
                applies=AN_ENTRY_WITH_NO_FILENAME,
            ),
            id="an-entry-with-no-filename-between-two-names",
        ),
        pytest.param(
            [
                _name_filter(),
                _name_filter(filename="second.baseline"),
                _name_filter(filename="third.baseline"),
            ],
            _warning_for_a_file_name(
                "third.baseline", earlier=("second.baseline",), unnamed=1
            ),
            id="an-entry-with-no-filename-before-two-names",
        ),
    ],
)
def test_a_name_filter_that_replaces_an_entry_with_no_filename_is_not_said_to_be_removable(
    tmp_path, monkeypatch, capture, entries, expected
):
    """An earlier ``is_baseline_file`` entry whose ``filename`` is missing, null or
    empty is still handed on, and detect-secrets keeps only the last entry of the
    path, so removing the last makes that earlier entry apply. The line never says
    the last entry can be removed, or tells the operator to remove it, then. It
    says that the last replaces the earlier ones, names the earlier entries that
    have a filename, counts the rest only beside a named one (with none named it
    names and counts none), and says what removing the last makes apply: the entry
    before it. Where that entry has no ``filename`` (a missing or
    a null one, which the dump leaves out) detect-secrets cannot run it, because it
    reads the filename with no default; where the filename is empty the entry
    applies and skips no file. Every entry is still handed on as written.

    Red at e3ced6bf: an earlier entry with no filename text is left out of the
    line, so with no other earlier entry the line is the single-entry text and ends
    "Remove the entry if you do not mean to leave those files out of the scan." (or
    "and can be removed."), and with another it lists only that one and says the
    one before applies instead, where the expected line counts the entry without a
    filename and says what applies."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_filter_entries(context, entries)
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == [item.get("filename") for item in entries]
    # A filename the operator left out, or wrote as null, is not handed on as a null:
    # the dump leaves the key out. The line says that detect-secrets cannot run such
    # an entry because the worker is handed none, which only holds without the key.
    left_out = [
        handed
        for handed, written in zip(seen["entries"], entries, strict=True)
        if written.get("filename") is None
    ]
    assert [item for item in left_out if "filename" in item] == []
    assert _name_filter_warnings(capture) == [expected]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("filename", "described"),
    [
        pytest.param(".", "filename .", id="a-single-dot"),
        pytest.param("..", "filename ..", id="a-double-dot"),
        pytest.param("", "an empty filename", id="an-empty-filename"),
    ],
)
def test_a_name_filter_no_scanned_file_can_match_is_warned_of_as_skipping_nothing(
    tmp_path, monkeypatch, capture, filename, described
):
    """detect-secrets compares the base name of each scanned file with the filename,
    and no scanned file has an empty base name, ``.`` or ``..``, so an entry with one
    of them skips no file, as one whose filename has a directory part skips none. The
    line says that and that the entry can be removed, and not that the filter skips
    every file named ``.``; an empty filename is named as such and not left as a gap.
    The entry is handed on as written, and is the only filter here, so the line also
    says that the default filters no longer apply while it is.

    Red at b186dcfb: a dot and a double dot get the line for a file name ("skips every
    file named ., wherever it sits in the scanned tree"), and an empty filename gets
    no line (an empty list where one line is expected)."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_name_filters(context, filename)
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == [filename]
    assert _name_filter_warnings(capture) == [
        _warning_for_a_name_no_file_has(described)
    ]


@pytest.mark.unit
@pytest.mark.parametrize(
    "entries",
    [
        pytest.param([_name_filter()], id="the-only-entry-has-no-filename-key"),
        pytest.param(
            [_name_filter(filename=None)], id="the-only-entry-has-a-null-filename"
        ),
        pytest.param(
            [_name_filter(filename="first.baseline"), _name_filter()],
            id="the-last-of-two-has-no-filename-key",
        ),
        pytest.param(
            [_name_filter(filename="first.baseline"), _name_filter(filename=None)],
            id="the-last-of-two-has-a-null-filename",
        ),
    ],
)
def test_a_last_name_filter_entry_without_a_filename_stops_the_scan_before_the_worker(
    tmp_path, monkeypatch, entries
):
    """detect-secrets applies the last entry of a filter and reads its ``filename``
    with no default, so a last ``is_baseline_file`` entry with no filename (the key
    left out, or null, which the dump leaves out) cannot run, and the worker would
    fail on the first file the two filters it always runs keep. The scan stops before
    it starts the worker, with a message of its own that names the filter, says that
    detect-secrets cannot run the entry without a filename and asks for one or for
    the entry's removal. It holds no value. An earlier entry with no filename under a
    last one that has one is not refused: the line for that case is pinned above.

    Red at b186dcfb: the scan does not stop (no refusal is raised: None where the
    message is expected), and the worker is handed the entries."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_filter_entries(context, entries)
    seen = _recording_worker(scanner, monkeypatch)

    refusal = _the_refusal(scanner, source)

    assert refusal == REFUSAL_OF_A_NAME_FILTER_WITH_NO_FILENAME
    assert seen == {}, "the scan started the worker"


@pytest.mark.unit
def test_a_name_filter_without_a_filename_that_a_repository_file_wrote_last_stops_the_scan(
    tmp_path, monkeypatch
):
    """A configuration read from the repository's own files lists an
    ``is_baseline_file`` entry with no filename after the entry the operator also
    names. An entry with no filename counts as the operator's once the operator's own
    settings name the filter (``_operator_authored``), so it is handed on, last, and
    detect-secrets would run it: the case the scan already stopped at, in the worker,
    with a message about the worker. The refusal for the last entry covers it, with
    the same message, because it reads what the worker would be handed and not who
    wrote the entry.

    Red at b186dcfb: the scan does not stop (no refusal is raised: None where the
    message is expected), and the worker is handed both entries."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    operators = {"path": IS_BASELINE_FILE_FILTER, "filename": "vendored.baseline"}
    scanner = _scanner_read_from_the_repository(
        context, [operators, _name_filter()], operators
    )
    seen = _recording_worker(scanner, monkeypatch)

    refusal = _the_refusal(scanner, source)

    assert refusal == REFUSAL_OF_A_NAME_FILTER_WITH_NO_FILENAME
    assert seen == {}, "the scan started the worker"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("repository_entries", "earlier"),
    [
        pytest.param(
            [_name_filter(), _name_filter(filename="vendored.baseline")],
            (),
            id="an-earlier-entry-with-no-filename",
        ),
        pytest.param(
            [
                _name_filter(filename="shared.baseline"),
                _name_filter(filename="shared.baseline"),
            ],
            ("shared.baseline",),
            id="an-earlier-entry-the-operator-names-only-through-this-one",
        ),
    ],
)
def test_the_line_does_not_say_what_removing_the_entry_makes_apply_beside_the_repositorys(
    tmp_path, monkeypatch, capture, repository_entries, earlier
):
    """The configuration was also read from a file of the scanned repository, which
    wrote an earlier ``is_baseline_file`` entry that counts as the operator's only
    while the operator's own settings name it: an entry with no filename counts once
    they name the filter, and one with a filename counts once they name that filename
    too. The last entry is the operator's own and names it, so removing it from their
    settings can leave the earlier entry out as well, and then nothing applies. The
    line says that the last entry replaces the earlier ones, and not that removing it
    makes the one before it apply, which holds only when every file of the
    configuration is the operator's.

    The shape arises outside this helper. A config document's lists are replaced
    whole when documents merge (``_merge_config_values``), so a merged
    ``filters_used`` holds one document's entries, except where an operator's
    ``--config-overrides`` appends to it with ``filters_used+=``
    (``_apply_config_override``): the repository file's entries first, the operator's
    after. And an entry a repository file lists counts as the operator's whenever the
    operator's own configuration names the same filter and, for an entry with a
    filename, the same filename.

    Red at b186dcfb: the line ends "removing it makes an entry with no filename apply,
    which detect-secrets cannot run: it needs the filename." (an earlier entry with no
    filename) and "removing it makes the one before it apply instead." (the entry the
    operator names only through this one)."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    operators = repository_entries[-1]
    scanner = _scanner_read_from_the_repository(context, repository_entries, operators)
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == [
        item.get("filename") for item in repository_entries
    ]
    assert _name_filter_warnings(capture) == [
        _warning_beside_an_entry_the_repository_wrote(
            operators["filename"], earlier=earlier
        )
    ]


@pytest.mark.unit
def test_the_earlier_name_filter_entries_are_redacted_as_the_last_one_is(
    tmp_path, monkeypatch, capture
):
    """The filenames of the earlier entries are the operator's text too, and the
    line shows them as it shows the last one's: through ``_listed_names``, which
    redacts the config's environment values before it cuts the name for display. An
    earlier entry whose filename the config read from the environment is named in
    the line without its value, also when the name is longer than the cut and the
    value crosses it. Cut first, the head of the value would be left in the line:
    redaction hides a piece of a value that sits beside the cut marker only when the
    piece starts at a word boundary, and here four letters come before the value.

    The name is 113 characters and the value is the last 109 of them, so the value
    starts at the fifth character and ends at the last, and the cut falls inside it.

    Pin: green at e3ced6bf and after. It turns red when ``_listed_names`` cuts a
    name before it redacts it (``text_without_values`` taken of the cut text): the
    line then holds the first 76 characters of the value."""
    value = "ENVCANARY-" + "0123456789" * 9 + ".baseline"
    name = "lead" + value
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    context.config._environment_values = [value]
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    # The premises: the cut falls inside the value, which starts before it.
    start = name.index(value)
    assert start < BASELINE_WARNING_MAX_NAME_CHARS < start + len(value)
    scanner = _scanner_with_own_name_filters(context, name, "plain.baseline")
    _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    warnings = _name_filter_warnings(capture)
    assert len(warnings) == 1, warnings
    assert "replaces the earlier ones, with filenames " in warnings[0], warnings[0]
    assert value[:12] not in warnings[0], warnings[0]
    assert "ENVCANARY" not in warnings[0], warnings[0]


@pytest.mark.unit
def test_a_name_filter_beside_other_filters_is_not_told_the_defaults_come_back(
    tmp_path, monkeypatch, capture
):
    """The sentence on the default filters is about the entry while it is the only
    filter in the operator's settings. With another one listed (here the UUID
    filter) the list holds a filter whether or not the entry is there, and a list
    drops the defaults whatever else it holds. The line gives the hint to remove
    the entry and says nothing of the default filters.

    Control: green at a5a3a352 and after. It turns red when the sentence on the
    default filters is given whatever else the operator lists."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    settings = DetectSecretsScanSettings(
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(
                path=IS_BASELINE_FILE_FILTER, filename="vendored.baseline"
            ),
            DetectSecretsScanSettingsFiltersUsed(**UUID_FILTER),
        ]
    )
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(scan_settings=settings)
        ),
    )
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == ["vendored.baseline"]
    assert UUID_FILTER["path"] in seen["filters"]
    assert _name_filter_warnings(capture) == [
        _warning_for_a_file_name("vendored.baseline", only_filter=False)
    ]


@pytest.mark.unit
def test_the_only_filter_clause_counts_what_the_scan_keeps_when_it_drops_the_verification_filter(
    tmp_path, monkeypatch, capture
):
    """The operator lists the verification filter and the name filter, and ASH runs
    offline, where verification is dropped from every source. The scan keeps one of
    the two, so the clause on the default filters is about that one: it says the entry
    is "the only filter this scan keeps from your scan_settings.filters_used", which
    holds, and not "the only filter listed", which is false for an operator who
    listed two (online the verification filter stays listed and removing the entry
    brings no default back).

    Red at b186dcfb: the line says "While it is the only filter listed in
    scan_settings.filters_used", where the expected line says "While it is the only
    filter this scan keeps from your scan_settings.filters_used"."""
    monkeypatch.setenv("ASH_OFFLINE", "1")
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_filter_entries(
        context,
        [{"path": VERIFICATION_FILTER}, _name_filter(filename="vendored.baseline")],
    )
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    # The premise: the worker is handed the name filter alone, so the scan kept one
    # of the two filters the operator listed.
    assert seen["filters"] == [IS_BASELINE_FILE_FILTER]
    assert _name_filter_warnings(capture) == [
        _warning_for_a_file_name("vendored.baseline")
    ]


@pytest.mark.unit
def test_the_only_filter_clause_counts_what_the_scan_keeps_when_it_refuses_a_word_list(
    tmp_path, monkeypatch, capture
):
    """The operator lists a word list filter that names no file, and the name filter.
    The scan refuses the word list with a warning of its own and keeps the name
    filter, so the clause on the default filters is about the one it keeps, as in the
    offline case above. The same holds for a word list refused because
    ``pyahocorasick`` is missing; the entry here is refused whatever is installed.

    Red at b186dcfb: the line says "While it is the only filter listed in
    scan_settings.filters_used", where the expected line says "While it is the only
    filter this scan keeps from your scan_settings.filters_used"."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_filter_entries(
        context,
        [{"path": WORDLIST_FILTER}, _name_filter(filename="vendored.baseline")],
    )
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    # The premise: the word list never reaches the worker.
    assert seen["filters"] == [IS_BASELINE_FILE_FILTER]
    assert _name_filter_warnings(capture) == [
        _warning_for_a_file_name("vendored.baseline")
    ]


def _recording_handed_settings(scanner, monkeypatch) -> dict:
    """Replace the worker with one that returns nothing and records the settings the
    scan handed it as they were handed: ``seen["settings"]`` is the
    ``scan_settings_dict``, with its ``filters_used`` present or left out."""
    seen: dict = {}

    def scanned(self, *, baseline, scan_paths, scan_settings_dict, **kwargs):
        seen["settings"] = dict(scan_settings_dict)
        collection_cls, _, _ = _detect_secrets_api()
        collection = collection_cls()
        collection.root = self._secrets_collection.root
        return collection

    monkeypatch.setattr(type(scanner), "_scan_in_worker", scanned)
    return seen


@pytest.mark.unit
def test_the_line_does_not_promise_the_defaults_back_when_a_trusted_baseline_lists_the_name_filter(
    tmp_path, monkeypatch, capture
):
    """The operator's own baseline, outside the tree, lists the name filter and no
    other filter, and the operator lists the filter in their own settings too, for
    a file of their own. The baseline's entry yields to the operator's, so the
    operator's entry is the only filter in the list, and the line says that
    detect-secrets' default filters no longer apply while it is, unless they are
    listed too. It does not say that removing the entry brings them back, because
    it would not: without it the baseline's own entry takes its place in the list,
    the hand-on leaves that entry out as not the operator's, and the worker is
    handed an empty ``filters_used``, which keeps only the two filters
    detect-secrets always runs and drops its default ones.

    Red at e3ced6bf: the line ends "...unless you list them too, and removing it
    brings them back.", which the expected line does not say. Red at b186dcfb: the
    line says "While it is the only filter listed in scan_settings.filters_used",
    where the expected line says "While it is the only filter this scan keeps from
    your scan_settings.filters_used"."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    operator = tmp_path / "operator.baseline"
    _write_baseline(source, filters_used=[SKIP_BY_NAME], path=operator)
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(
                baseline_file=str(operator),
                scan_settings=DetectSecretsScanSettings(
                    filters_used=[
                        DetectSecretsScanSettingsFiltersUsed(
                            path=IS_BASELINE_FILE_FILTER, filename="vendored.baseline"
                        )
                    ]
                ),
            )
        ),
    )
    assert scanner._baseline_entries_trusted() is True
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filters_handed_on(seen) == ["vendored.baseline"]
    assert _name_filter_warnings(capture) == [
        _warning_for_a_file_name("vendored.baseline")
    ]

    # The same baseline without the operator's entry: the baseline's own takes its
    # place in the list, is left out of what the worker is handed, and the worker
    # is handed an empty list, not no list.
    without_the_entry = DetectSecretsScanner(
        context=PluginContext(
            source_dir=tmp_path / "src",
            output_dir=tmp_path / "out",
            work_dir=tmp_path / "out" / "converted",
            config=get_default_config(),
        ),
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(baseline_file=str(operator))
        ),
    )
    assert without_the_entry._baseline_entries_trusted() is True
    handed = _recording_handed_settings(without_the_entry, monkeypatch)
    capture.clear()

    without_the_entry.scan(target=source, target_type="source")

    assert handed["settings"]["filters_used"] == []
    assert _name_filter_warnings(capture) == []


@pytest.mark.unit
def test_the_name_filter_warning_is_one_line_of_text_that_markup_does_not_read(
    tmp_path, monkeypatch, capture
):
    """The filename is the operator's text and can hold anything. The line shows
    the whole message as one pass of ``shown_on_one_line`` and logs it without
    markup, as the module's other lines about configured values do: a newline is
    written as an escape and a tag is printed as written.

    Red at 10eacc7b: no WARNING is logged for the entry (an empty list where one
    line is expected). Red at a5a3a352: the line ends after the hint to remove the
    entry, with no sentence on the default filters. Red at e3ced6bf: the line ends
    "...unless you list them too, and removing it brings them back.", which the
    expected line does not say. Red at b186dcfb: the line says "While it is the only
    filter listed in scan_settings.filters_used", where the expected line says
    "While it is the only filter this scan keeps from your
    scan_settings.filters_used"."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_name_filters(context, "[bold]first\nsecond.baseline")
    _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert _name_filter_warnings(capture) == [
        _warning_for_a_file_name("[bold]first\\x0asecond.baseline")
    ]
    (record,) = _name_filter_records(capture)
    assert getattr(record, "markup", None) is False


@pytest.mark.unit
def test_the_name_filter_warning_hides_a_filename_read_from_the_environment(
    tmp_path, monkeypatch, capture
):
    """A filename the config read from the environment is redacted with the config's
    environment values, as every configured value a line shows is: the line is still
    logged, naming the filter, and the value is not in it.

    Red at 10eacc7b: no WARNING is logged for the entry (an empty list where one
    line is expected)."""
    canary = "ENVCANARY-5e2b.baseline"
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    context.config._environment_values = [canary]
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_with_own_name_filters(context, canary)
    _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    warnings = _name_filter_warnings(capture)
    assert len(warnings) == 1, warnings
    assert "ENVCANARY" not in warnings[0], warnings[0]


@pytest.mark.unit
def test_a_name_filter_the_operators_baseline_supplies_draws_no_warning(
    tmp_path, monkeypatch, capture
):
    """Control: the operator's own baseline, outside the tree, lists the name filter
    as an updated baseline does. The entry is loaded into the settings and left out
    of what the worker is handed (it is not the operator's own entry), so there is
    nothing to warn of.

    Control: green at 10eacc7b and after."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    operator = tmp_path / "operator.baseline"
    _write_baseline(source, filters_used=[SKIP_BY_NAME], path=operator)
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(baseline_file=str(operator))
        ),
    )
    assert scanner._baseline_entries_trusted() is True
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    # The premises: the scan reached the worker, handed it no name filter, and left
    # the tree's own baseline in the scan set.
    assert IS_BASELINE_FILE_FILTER not in seen["filters"]
    assert BASELINE_NAME in seen["names"]
    assert _name_filter_warnings(capture) == []


@pytest.mark.unit
def test_a_name_filter_the_repositorys_config_wrote_draws_no_warning(
    tmp_path, monkeypatch, capture
):
    """Control: a configuration read from the repository's own files names the
    filter. The entry is the repository's, and the worker is not handed it, so
    there is nothing to warn of; the repository's other filter is handed on.

    Control: green at 10eacc7b and after."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = _scanner_read_from_the_repository(
        context, [NAME_FILTER_OF_THE_REPOSITORY, UUID_FILTER]
    )
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert UUID_FILTER["path"] in seen["filters"]
    assert IS_BASELINE_FILE_FILTER not in seen["filters"]
    assert _name_filter_warnings(capture) == []


@pytest.mark.unit
def test_operator_filters_without_a_name_filter_draw_no_warning(
    tmp_path, monkeypatch, capture
):
    """Control: the operator's own settings list a filter that is not the name
    filter. It is handed on, and the scan has nothing to say of it.

    Control: green at 10eacc7b and after."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    _write_baseline(source, notes=PLANTED)
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(
                scan_settings=DetectSecretsScanSettings(
                    filters_used=[DetectSecretsScanSettingsFiltersUsed(**UUID_FILTER)]
                )
            )
        ),
    )
    seen = _recording_worker(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert seen["filters"] == [UUID_FILTER["path"]]
    assert _name_filter_warnings(capture) == []


@pytest.mark.unit
@pytest.mark.parametrize(
    "operator_filters",
    [[], [UUID_FILTER]],
    ids=["no-operator-filters", "an-operator-filter"],
)
def test_an_updated_baseline_in_the_ash_directory_does_not_skip_the_trees_baseline(
    tmp_path, monkeypatch, capture, operator_filters
):
    """ASH looks for ``.ash/.secrets.baseline`` before ``.secrets.baseline``. An
    updated baseline found there lists ``is_baseline_file`` naming
    ``.secrets.baseline`` and a canary filter. It is a file of the scanned tree, so
    its settings are not loaded and its name filter is not handed to the worker,
    and the tree's own ``.secrets.baseline`` at the root stays in the scan set. With
    an operator filter of their own the hand-on of filters is the code that runs,
    and the worker is handed that filter alone.

    Pin: green at 10eacc7b and after. It turns red when the scan hands the worker a
    name filter for the baseline it found (an entry added to what the worker is
    handed, such as one written after ``scan_settings_dict["filters_used"] =
    kept_filters``), or when the in-tree baseline's settings are loaded
    (``settings_trusted = True`` in ``_process_config_options``: the canary filter
    reaches the worker).

    With no filter of the operator's own the worker is handed no ``filters_used``
    at all, and not an empty one: an empty list reaches detect-secrets as "no
    filters", which drops its default filters, so every scan with the default
    configuration would lose them while the line's remark on the default filters
    read as true. Pin: green at b186dcfb and after. It turns red when the list is put
    into the settings even when it is empty (the gate on the list's length before
    ``scan_settings_dict["filters_used"]`` is written)."""
    canary = {"path": SEQUENTIAL_FILTER}
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    ash_directory = source / ".ash"
    ash_directory.mkdir()
    _write_baseline(
        source, filters_used=[SKIP_BY_NAME, canary], path=ash_directory / BASELINE_NAME
    )
    _write_baseline(source, notes=PLANTED)
    settings = DetectSecretsScanSettings(
        filters_used=[
            DetectSecretsScanSettingsFiltersUsed(**entry) for entry in operator_filters
        ]
    )
    scanner = DetectSecretsScanner(
        context=context,
        config=DetectSecretsScannerConfig(
            options=DetectSecretsScannerConfigOptions(scan_settings=settings)
        ),
    )
    # The premises: ASH's own lookup chose the baseline in the ``.ash`` directory,
    # and it is the repository's file.
    assert scanner._baseline_in_use()
    assert scanner._baseline_named.as_posix().endswith(f".ash/{BASELINE_NAME}")
    assert scanner._baseline_entries_trusted() is False
    seen = _recording_worker_by_path(scanner, monkeypatch)
    capture.clear()

    scanner.scan(target=source, target_type="source")

    assert BASELINE_NAME in seen["paths"]
    assert seen["filters"] == [item["path"] for item in operator_filters]
    assert seen["has_filters_used"] is bool(operator_filters)
    assert IS_BASELINE_FILE_FILTER not in seen["filters"]
    assert _name_filter_warnings(capture) == []


@pytest.mark.integration
@pytest.mark.parametrize(
    ("filenames", "key_is_reported"),
    [
        pytest.param(
            (f".ash/{BASELINE_NAME}",),
            True,
            id="a-filename-with-a-directory-part-skips-nothing",
        ),
        pytest.param(
            (BASELINE_NAME,),
            False,
            id="the-trees-own-baseline-name-skips-the-trees-file",
        ),
        pytest.param(
            (BASELINE_NAME, "other.baseline"),
            True,
            id="the-last-of-two-entries-is-the-one-that-applies",
        ),
    ],
)
def test_the_real_worker_applies_the_operators_name_filter_as_the_line_says(
    tmp_path, monkeypatch, filenames, key_is_reported
):
    """The line for the operator's own ``is_baseline_file`` entry makes three claims
    about detect-secrets: it compares the base name of each scanned file with the
    filename (so ``.secrets.baseline`` skips the tree's own file of that name), a
    filename with a directory part equals no base name (so ``.ash/.secrets.baseline``
    skips nothing), and only the last entry of the filter applies (so
    ``.secrets.baseline`` before ``other.baseline`` skips nothing). Every other test
    of the line replaces the worker, so none of them runs what the claims are about.
    This one runs the real worker over a tree whose root ``.secrets.baseline`` holds
    a key under a key of its own, with the operator's entries as the only filters:
    the key is reported for the first and third cases and is not for the second,
    where the worker skips the whole file.

    Pin: green at b186dcfb and after. It turns red when the scan hands the worker the
    base name of the entry's filename in place of the filename (the first case then
    skips the tree's file and reports nothing), or when detect-secrets compares the
    names another way, which is the change in a later release that would make the
    line untrue."""
    monkeypatch.chdir(tmp_path)
    context = _context(tmp_path)
    source = Path(context.source_dir)
    text = _write_baseline(source, notes=PLANTED)
    line = next(
        number
        for number, content in enumerate(text.splitlines(), 1)
        if PLANTED in content
    )
    scanner = _scanner_with_own_name_filters(context, *filenames)
    assert scanner._baseline_in_use()
    assert scanner._baseline_entries_trusted() is False

    report = scanner.scan(target=source, target_type="source")

    assert report is not False
    found = _on_the_baseline(report)
    if key_is_reported:
        assert (AWS_RULE, line) in found
    else:
        assert found == []
