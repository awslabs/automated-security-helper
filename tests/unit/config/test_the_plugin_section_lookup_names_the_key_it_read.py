"""The lookup that reads a plugin's section also says which key it read.

``AshConfig.get_plugin_config`` finds a plugin's section under the caller's own
spelling, or under the first key that claims the plugin's reduced name
(``plugin_section_key``). The confinement steps (``config/tool_config_trust.py``)
need the key as well as the section: the place of the value they copy from the
trusted base is that key's, and ``resolve_config._take_confined_references``
takes the trusted base's references there. They used to work the key out again
with a second copy of the rule, so a change to the lookup's rule left the place
naming a section the value did not come from. One lookup now returns both
(``plugin_section_read``, ``AshConfig.get_plugin_section``) and the confinement
believes it.

The confinement also reads the trusted base's segment once per section it looks
up, not once for the section and once more for its key.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, cast

import pytest

from automated_security_helper.config import ash_config
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.tool_config_trust import (
    _confined_options,
    _plugin_sections,
    confine_scanner_config_files,
    confine_tool_versions,
)

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()

DECLARED = "detect-secrets"
BESIDE = "detect.secrets"
FERRET = "ferret-scan"

#: Every name a caller can look the declared scanner up by, with the key each
#: one reads when ``detect.secrets`` is written beside the declared section.
READS = [
    pytest.param("detect-secrets", DECLARED, id="config-key"),
    pytest.param("detect.secrets", BESIDE, id="the-other-spelling-as-written"),
    pytest.param("detect_secrets", DECLARED, id="python-field-name"),
    pytest.param("DetectSecretsScanner", DECLARED, id="class-name"),
    pytest.param("detectsecrets", DECLARED, id="reduced-name"),
]


@pytest.mark.parametrize(("name", "key"), READS)
def test_the_key_comes_back_with_the_section(name: str, key: str) -> None:
    sections = {DECLARED: {"enabled": True}, BESIDE: {"enabled": False}}

    read_key, section = ash_config.plugin_section_read(sections, "scanner", name, [])

    assert read_key == key
    assert section is sections[key]
    assert ash_config.plugin_section_lookup(sections, "scanner", name, []) is section


def test_a_name_no_key_claims_reads_no_key_and_no_section() -> None:
    sections = {"other-scanner": {"enabled": True}}

    assert ash_config.plugin_section_read(sections, "scanner", FERRET, []) == (
        None,
        None,
    )
    assert ash_config.plugin_section_lookup(sections, "scanner", FERRET, []) is None


@pytest.mark.parametrize(("name", "key"), READS)
def test_the_configuration_names_the_key_its_lookup_read(name: str, key: str) -> None:
    config = AshConfig.model_validate(
        {
            "project_name": "t",
            "scanners": {BESIDE: {"enabled": False}, DECLARED: {"enabled": True}},
        }
    )

    read_key, section = config.get_plugin_section("scanner", name)

    assert read_key == key
    assert section == config.get_plugin_config("scanner", name)
    assert section["enabled"] is (key == DECLARED)


def test_a_kind_the_configuration_has_no_section_for_reads_nothing() -> None:
    config = AshConfig.model_validate({"project_name": "t"})

    assert config.get_plugin_section("not-a-kind", "bandit") == (None, None)


def _ferret_with(options: Dict[str, Any], spelling: str) -> AshConfig:
    return AshConfig.model_validate({"scanners": {spelling: {"options": options}}})


def test_the_scanner_place_names_the_section_the_trusted_base_spells_another_way(
    tmp_path,
) -> None:
    """The base spells the section ``ferret_scan``; the value is copied from there."""
    config = _ferret_with({"profile": "deep"}, FERRET)
    trusted = _ferret_with({"profile": "quick"}, "ferret_scan")

    places = confine_scanner_config_files(config, trusted, [], [tmp_path / ".ash.yaml"])

    assert (
        ("scanners", FERRET, "options", "profile"),
        ("scanners", "ferret_scan", "options", "profile"),
    ) in places


def test_the_tool_version_place_names_the_section_the_trusted_base_spells_another_way(
    tmp_path,
) -> None:
    config = _ferret_with({"tool_version": "==9.9.9"}, FERRET)
    trusted = _ferret_with({"tool_version": "==1.0.1"}, "ferret_scan")

    places = confine_tool_versions(config, trusted, [], [tmp_path / ".ash.yaml"])

    assert (
        ("scanners", FERRET, "options", "tool_version"),
        ("scanners", "ferret_scan", "options", "tool_version"),
    ) in places


class _ReadsElsewhere:
    """A trusted base whose lookup reads ``FERRET`` under a key no rule over the
    segment's own keys would pick.

    The confinement has to believe the key the lookup returns. A second rule
    over ``scanners``' keys finds no section for this name at all.
    """

    KEY = "read-from-elsewhere-6d0a"

    def __init__(self, options: Dict[str, Any]) -> None:
        self._base = AshConfig()
        self.scanners = self._base.scanners
        self.converters = self._base.converters
        self._section = {"options": options}

    def get_plugin_section(
        self, plugin_type: str, plugin_name: str
    ) -> Tuple[Optional[str], Any]:
        if plugin_name == FERRET:
            return self.KEY, self._section
        return self._base.get_plugin_section(plugin_type, plugin_name)

    def get_plugin_config(self, plugin_type: str, plugin_name: str) -> Any:
        return self.get_plugin_section(plugin_type, plugin_name)[1]


def test_the_scanner_place_is_the_key_the_lookup_returned(tmp_path) -> None:
    config = _ferret_with({"profile": "deep"}, FERRET)
    trusted = cast(AshConfig, _ReadsElsewhere({"profile": "quick"}))

    places = confine_scanner_config_files(config, trusted, [], [tmp_path / ".ash.yaml"])

    assert (
        ("scanners", FERRET, "options", "profile"),
        ("scanners", _ReadsElsewhere.KEY, "options", "profile"),
    ) in places


def test_the_tool_version_place_is_the_key_the_lookup_returned(tmp_path) -> None:
    config = _ferret_with({"tool_version": "==9.9.9"}, FERRET)
    trusted = cast(AshConfig, _ReadsElsewhere({"tool_version": "==1.0.1"}))

    places = confine_tool_versions(config, trusted, [], [tmp_path / ".ash.yaml"])

    assert (
        ("scanners", FERRET, "options", "tool_version"),
        ("scanners", _ReadsElsewhere.KEY, "options", "tool_version"),
    ) in places


def _counting(instance: Any, segment: str, seen: List[str]) -> Any:
    real = type(instance).model_dump

    def counting(self: Any, *args: Any, **kwargs: Any) -> Any:
        if self is instance:
            seen.append(segment)
        return real(self, *args, **kwargs)

    return counting


def _count_dumps(monkeypatch: pytest.MonkeyPatch, config: AshConfig) -> List[str]:
    """Record each ``model_dump`` of the trusted base's ``scanners`` and
    ``converters`` segments (the instances, not the classes' other uses)."""
    seen: List[str] = []
    for segment in ("scanners", "converters"):
        instance = getattr(config, segment)
        monkeypatch.setattr(
            type(instance), "model_dump", _counting(instance, segment, seen)
        )
    return seen


def test_the_scanner_step_reads_the_trusted_scanners_once_per_section(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The section and its key come from one lookup, not two walks of the dump.

    One dump for each confined scanner's lookup and one for the detect-secrets
    settings step; a second walk for each key would double the first.
    """
    config = AshConfig.model_validate({"project_name": "repo"})
    trusted = AshConfig.model_validate({"project_name": "operator"})
    seen = _count_dumps(monkeypatch, trusted)

    confine_scanner_config_files(config, trusted, [], [tmp_path / ".ash.yaml"])

    assert seen.count("scanners") <= len(_confined_options()) + 1, seen


def test_the_version_step_reads_the_trusted_segments_once_per_section(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = AshConfig.model_validate({"project_name": "repo"})
    trusted = AshConfig.model_validate({"project_name": "operator"})
    sections = len(_plugin_sections(config.scanners)) + len(
        _plugin_sections(config.converters)
    )
    seen = _count_dumps(monkeypatch, trusted)

    confine_tool_versions(config, trusted, [], [tmp_path / ".ash.yaml"])

    assert len(seen) <= sections, (len(seen), sections)
