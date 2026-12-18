"""Three texts in ``config/ash_config.py`` say what the code they describe does.

* ``sandbox.network_scanners``. With no list, each scanner's own declaration
  decides whether it gets a network (``build_scanner_policy`` in
  ``utils/sandbox/policy.py``): its class-level ``sandbox_requirements`` sets
  ``network`` and does not set ``network_requires_grant``. The field's
  description names exactly the shipped scanners that declare one that way. A
  scanner that decides per instance, as detect-secrets and cfn-guard do through a
  property, has no class-level declaration and is not named.
* ``MCPResourceManagementConfig``. Its docstring names every field the MCP server
  enforces and says how many there are. The model says which: the description of
  each of the others starts "Not enforced".
* The warning for a recorded config that holds two spellings of one plugin's
  section. Where both are mappings, the declared spelling wins where both set a
  key, and a key only the other spelling sets is kept. Where they are not both
  mappings, the declared spelling's value is read whole and nothing of the other
  is kept.

The first reads each shipped scanner's class through its manifest, as the manifest
registry tests do, and starts no scanner.
"""

from __future__ import annotations

import inspect
import logging
import re
from typing import Dict, Iterable, Iterator, List, Set

import pytest
from pydantic import RootModel, ValidationError

from automated_security_helper.base.plugin_config import plugin_config_key
from automated_security_helper.base.plugin_manifest import resolve_ref
from automated_security_helper.config.ash_config import (
    MCPResourceManagementConfig,
    ReporterConfigSegment,
    SandboxConfig,
)
from automated_security_helper.plugin_manifests import scanner_manifests
from automated_security_helper.utils.log import ASH_LOGGER
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.unknown_keys import TOLERATE_STORED_CONFIG

pytestmark = pytest.mark.unit

#: How many fields the section's docstring may say the server enforces, in words.
_COUNT_WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five"}


def _shipped_scanners() -> Dict[str, type]:
    """Every shipped scanner class, by the name it is configured under."""
    scanners: Dict[str, type] = {}
    for manifest in scanner_manifests():
        scanner = resolve_ref(manifest.entry_points.scanner)
        scanners[plugin_config_key(scanner)] = scanner
    return scanners


def _declares_a_network_by_default(scanner: type) -> bool:
    """Whether the scanner's class-level declaration grants it a network.

    The rule ``build_scanner_policy`` applies when ``network_scanners`` is null:
    the declared ``network`` is set and ``network_requires_grant`` is not.
    Anything on the class that is not a ``SandboxRequirements`` (a property, which
    answers per instance, or no declaration at all) grants none.
    """
    need = getattr(scanner, "sandbox_requirements", None)
    return (
        isinstance(need, SandboxRequirements)
        and need.network is True
        and not need.network_requires_grant
    )


def _declared_network_scanners(scanners: Dict[str, type]) -> Set[str]:
    return {
        name
        for name, scanner in scanners.items()
        if _declares_a_network_by_default(scanner)
    }


def _names_in(text: str, names: Iterable[str]) -> Set[str]:
    """The names ``text`` holds as whole names: ``trivy`` is not in ``trivy-repo``."""
    return {
        name
        for name in names
        if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text)
    }


def test_the_network_scanners_text_names_the_scanners_that_declare_a_network():
    scanners = _shipped_scanners()
    declared = _declared_network_scanners(scanners)
    description = SandboxConfig.model_fields["network_scanners"].description or ""

    named = _names_in(description, scanners)

    assert named == declared, (
        f"declared a network but not named: {sorted(declared - named)}; "
        f"named but declaring none: {sorted(named - declared)}"
    )


def test_the_derivation_is_not_a_short_list_and_does_not_over_reach():
    """Controls for the derivation above.

    Trivy and trivy-repo share one class-level declaration through their base, so
    both are in it. detect-secrets declares its need through a property that
    follows settings the scanned repository writes, cfn-guard through a property
    with no network, and bandit declares no network: none of the three is granted
    one by default.
    """
    scanners = _shipped_scanners()
    declared = _declared_network_scanners(scanners)

    assert {"trivy", "trivy-repo"} <= declared, sorted(declared)
    for name in ("detect-secrets", "cfn-guard", "bandit"):
        assert name in scanners, sorted(scanners)
        assert name not in declared, name


def test_the_resource_section_docstring_names_the_fields_the_server_enforces():
    fields = MCPResourceManagementConfig.model_fields
    enforced = {
        name
        for name, field in fields.items()
        if not (field.description or "").startswith("Not enforced")
    }
    docstring = inspect.cleandoc(MCPResourceManagementConfig.__doc__ or "")

    # The server reads these three from the operator's section: the scan limit and
    # the timeout in cli/mcp_tools.py and cli/mcp/workspace.py, and the per-session
    # limit in cli/mcp/sessions.py.
    assert enforced == {
        "max_concurrent_scans",
        "max_concurrent_scans_per_session",
        "scan_timeout_seconds",
    }, sorted(enforced)
    missing = sorted(name for name in enforced if f"``{name}``" not in docstring)
    assert not missing, f"the docstring does not name {missing}"
    assert f"enforces {_COUNT_WORDS[len(enforced)]} of these" in docstring, docstring


@pytest.fixture
def ash_log() -> Iterator[List[logging.LogRecord]]:
    records: List[logging.LogRecord] = []

    class _Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    handler = _Collect(level=logging.DEBUG)
    previous_level = ASH_LOGGER.level
    ASH_LOGGER.addHandler(handler)
    ASH_LOGGER.setLevel(logging.DEBUG)
    try:
        yield records
    finally:
        ASH_LOGGER.removeHandler(handler)
        ASH_LOGGER.setLevel(previous_level)


def _spelling_warnings(records: List[logging.LogRecord]) -> List[str]:
    """The warnings that name the two spellings of the csv section."""
    return [
        record.getMessage()
        for record in records
        if "'csv' and 'CSV'" in record.getMessage()
    ]


def test_a_recorded_section_in_two_spellings_keeps_a_key_only_the_other_sets(ash_log):
    segment = ReporterConfigSegment.model_validate(
        {
            "csv": {"extension": "txt"},
            "CSV": {"extension": "log", "enabled": False},
        },
        context={TOLERATE_STORED_CONFIG: []},
    )

    assert segment.csv.extension == "txt"
    assert segment.csv.enabled is False
    assert _spelling_warnings(ash_log), "no warning named the two spellings"


def test_two_spellings_that_agree_read_alike_and_warn_of_nothing(ash_log):
    """Control: a second spelling that adds nothing and differs in nothing."""
    segment = ReporterConfigSegment.model_validate(
        {"csv": {"extension": "txt"}, "CSV": {"extension": "txt"}},
        context={TOLERATE_STORED_CONFIG: []},
    )

    assert segment.csv.extension == "txt"
    assert not _spelling_warnings(ash_log)


#: The warning for two spellings ends in one of two sentences, by the shape of the
#: pair. The first is for two mappings, which the merge joins key by key. The second
#: is for any other pair, where the merge takes the declared spelling's value whole.
_TWO_MAPPINGS_WARNING = (
    "The recorded configuration's reporters section holds 'csv' and 'CSV' for one "
    "plugin; where both set a key, 'csv' wins, and a key only 'CSV' sets is kept."
)
_NOT_TWO_MAPPINGS_WARNING = (
    "The recorded configuration's reporters section holds 'csv' and 'CSV' for one "
    "plugin; they are not both mappings, so 'csv' is read whole and nothing of "
    "'CSV' is kept."
)


def test_two_recorded_mappings_read_key_by_key_and_the_warning_says_so(ash_log):
    """Control for the two below: the pair they are not is two mappings."""
    segment = ReporterConfigSegment.model_validate(
        {
            "csv": {"extension": "txt"},
            "CSV": {"extension": "log", "enabled": False},
        },
        context={TOLERATE_STORED_CONFIG: []},
    )

    assert set(_spelling_warnings(ash_log)) == {_TWO_MAPPINGS_WARNING}
    assert segment.csv.extension == "txt"
    assert segment.csv.enabled is False


@pytest.mark.parametrize("declared", ["txt", 3, None], ids=["text", "number", "null"])
def test_a_declared_section_that_is_not_a_mapping_is_read_whole(ash_log, declared):
    """Nothing of a second spelling that is a mapping is kept beside it.

    The merge takes the declared spelling's value as recorded when the pair is not
    two mappings, so the section is validated from that value alone and, being no
    mapping, is refused.
    """
    with pytest.raises(ValidationError) as refused:
        ReporterConfigSegment.model_validate(
            {
                "csv": declared,
                "CSV": {"extension": "log", "enabled": False},
            },
            context={TOLERATE_STORED_CONFIG: []},
        )

    assert set(_spelling_warnings(ash_log)) == {_NOT_TWO_MAPPINGS_WARNING}
    refusals = [(error["loc"], error["input"]) for error in refused.value.errors()]
    assert (("csv",), declared) in refusals, refusals


def test_a_second_spelling_that_is_not_a_mapping_is_dropped_whole(ash_log):
    """The same sentence from the other side: the declared mapping stands."""
    segment = ReporterConfigSegment.model_validate(
        {"csv": {"extension": "txt"}, "CSV": "log"},
        context={TOLERATE_STORED_CONFIG: []},
    )

    assert set(_spelling_warnings(ash_log)) == {_NOT_TWO_MAPPINGS_WARNING}
    assert segment.csv.extension == "txt"
    assert segment.csv.enabled is True


class _Note(RootModel[str]):
    """A model, and no mapping: it dumps to the text it wraps."""


def test_a_declared_model_that_dumps_to_text_is_read_whole(ash_log):
    """A model counts as the mapping it dumps to, and this one dumps to text.

    So the pair is a mapping and a string, not two mappings, whatever the declared
    spelling is held as. The merge takes the declared spelling's value whole, so the
    section is validated from that text alone and, being no mapping, is refused.
    """
    with pytest.raises(ValidationError) as refused:
        ReporterConfigSegment.model_validate(
            {
                "csv": _Note("txt"),
                "CSV": {"extension": "log", "enabled": False},
            },
            context={TOLERATE_STORED_CONFIG: []},
        )

    assert set(_spelling_warnings(ash_log)) == {_NOT_TWO_MAPPINGS_WARNING}
    refusals = [(error["loc"], error["input"]) for error in refused.value.errors()]
    assert (("csv",), "txt") in refusals, refusals


def test_a_second_spelling_model_that_dumps_to_text_is_dropped_whole(ash_log):
    """The same sentence from the other side: the declared mapping stands.

    The second spelling is held as a model that dumps to text, so nothing of it is
    kept beside the mapping.
    """
    segment = ReporterConfigSegment.model_validate(
        {"csv": {"extension": "txt"}, "CSV": _Note("log")},
        context={TOLERATE_STORED_CONFIG: []},
    )

    assert set(_spelling_warnings(ash_log)) == {_NOT_TWO_MAPPINGS_WARNING}
    assert segment.csv.extension == "txt"
    assert segment.csv.enabled is True
