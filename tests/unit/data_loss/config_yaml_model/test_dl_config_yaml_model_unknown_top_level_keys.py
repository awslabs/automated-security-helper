"""A top-level key the model does not have is reported, not silently dropped.

The model ignores an unknown top-level key together with everything under it,
so a misspelled ``global_settings`` dropped every suppression written below
it and a scan said nothing. A scan now says which key it ignored. The leniency
itself is unchanged: the file still loads.
"""

import pytest

from automated_security_helper.config.resolve_config import (
    load_config_file_for_run,
    resolve_config,
)
from tests.unit.data_loss.config_yaml_model.dl_config_documents import (
    DOCUMENT,
    document,
    survivors,
    survivors_of,
    write_config,
)
from tests.unit.data_loss.dl_kit.dl_mutations import yaml_text
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed

pytestmark = pytest.mark.unit


def _renamed(old: str, new: str) -> dict:
    renamed = document()
    return {(new if key == old else key): value for key, value in renamed.items()}


def _resolve(tmp_path, monkeypatch, plain):
    path = write_config(tmp_path, yaml_text(plain))
    monkeypatch.chdir(tmp_path)
    return resolve_config(path, source_dir=tmp_path, fallback_to_default=False)


def _texts(config, needle):
    return [t for t in config._resolution_warnings if needle in t]


def test_a_misspelled_global_settings_is_named_and_its_siblings_survive(
    tmp_path, monkeypatch
):
    config = _resolve(
        tmp_path, monkeypatch, _renamed("global_settings", "global_setting")
    )

    assert _texts(config, "'global_setting'") == [
        "Unknown top-level field 'global_setting' - a scan ignores it"
    ]
    survived = survivors(config)
    expected = survivors_of(DOCUMENT)
    for name in ("project_name", "scanners", "reporters"):
        assert survived[name] == expected[name]
    # The section is the documented ignore: what it held is not read.
    assert survived["suppressions"] == []


def test_a_misspelled_scanners_section_is_named_and_global_settings_survive(
    tmp_path, monkeypatch
):
    config = _resolve(tmp_path, monkeypatch, _renamed("scanners", "scaners"))

    assert len(_texts(config, "'scaners'")) == 1
    assert survivors(config)["suppressions"] == survivors_of(DOCUMENT)["suppressions"]


def test_a_respelled_declared_field_names_the_declared_spelling(tmp_path, monkeypatch):
    config = _resolve(
        tmp_path, monkeypatch, _renamed("global_settings", "global-settings")
    )

    assert _texts(config, "'global-settings'") == [
        (
            "Unknown top-level field 'global-settings' - a scan ignores it; "
            "write 'global_settings'."
        )
    ]


def test_a_key_read_from_the_environment_is_named_by_its_reference(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ASH_VAR_K", "dlcanary")
    plain = document()
    plain["${ASH_VAR_K}"] = "x"
    config = _resolve(tmp_path, monkeypatch, plain)

    assert _texts(config, "'${ASH_VAR_K}'")
    assert_not_echoed(config._resolution_warnings)


def test_a_key_read_from_the_environment_gets_no_hint_about_what_it_holds(
    tmp_path, monkeypatch
):
    """A variable that holds another spelling of a declared field is named by
    its reference alone. The plain key ``global-settings`` is told to write
    ``global_settings`` (the control above); for a key read from the
    environment that hint would tell the reader what the variable holds."""
    monkeypatch.setenv("ASH_VAR_K", "global-settings")
    config = _resolve(
        tmp_path, monkeypatch, _renamed("global_settings", "${ASH_VAR_K}")
    )

    texts = _texts(config, "'${ASH_VAR_K}'")

    assert texts == ["Unknown top-level field '${ASH_VAR_K}' - a scan ignores it"]
    assert "write '" not in texts[0]
    assert "global_settings" not in texts[0]
    assert_not_echoed(config._resolution_warnings, "global-settings")


@pytest.mark.parametrize(
    "extra",
    [
        pytest.param({}, id="control-plain-document"),
        pytest.param(
            {"$schema": "https://example.invalid/schema.json"}, id="control-schema"
        ),
        pytest.param({"build": {}}, id="control-internal-field"),
    ],
)
def test_a_known_top_level_key_adds_no_unknown_field_text(tmp_path, monkeypatch, extra):
    plain = document()
    plain.update(extra)
    config = _resolve(tmp_path, monkeypatch, plain)

    assert _texts(config, "Unknown top-level field") == []


def test_the_file_route_without_a_chain_reports_the_same(tmp_path):
    path = write_config(tmp_path, yaml_text(_renamed("scanners", "scaners")))

    config = load_config_file_for_run(path)[1]

    assert len(_texts(config, "'scaners'")) == 1
