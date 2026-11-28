"""A TOML file that holds no settings is reported by the config walk, which names
it as it names every file of the chain. A base the environment chose is shown as
<value>, never by the path its variable gave, and a base is not said to leave the
defaults: the settings of the file that extends it still apply."""

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

#: The variable that names the base. A config file reads only variables that
#: start with ASH_.
BASE_VARIABLE = "ASH_TEST_EMPTY_BASE"

#: What the report of a base says in place of "the defaults apply".
BASE_WORDING = "the settings of the file that extends it apply"


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _reports(capture):
    """The text of each WARNING-or-higher ash record that says a file holds no
    settings."""
    return [
        record.getMessage()
        for record in ash_warnings(capture)
        if "holds no settings" in record.getMessage()
    ]


@pytest.mark.parametrize(
    "text",
    ["", "# every setting was here\n"],
    ids=["empty", "comment"],
)
def test_empty_field_a_base_the_environment_chose_is_named_by_reference(
    tmp_path, monkeypatch, capture, text
):
    base = write_text(tmp_path / f"{CANARY}-base.toml", text)
    monkeypatch.setenv(BASE_VARIABLE, base.name)
    root = write_text(
        tmp_path / ".ash.yaml",
        "extends: ${" + BASE_VARIABLE + "}\nproject_name: child\n",
    )

    config = resolve_config(config_path=root, fallback_to_default=False)

    assert config.project_name == "child"
    reports = _reports(capture)
    assert len(reports) == 1, f"expected one report of the base; seen: {reports}"
    assert_not_echoed(ash_messages(capture))
    report = reports[0]
    assert "<value>" in report, f"the base is not named <value>: {report}"
    assert BASE_WORDING in report, (
        f"the extending file's settings are not said to apply: {report}"
    )
    assert "defaults apply" not in report, (
        f"a base is said to leave the defaults: {report}"
    )


def test_empty_field_a_base_the_file_names_is_named_by_its_path(tmp_path, capture):
    write_text(tmp_path / "base.toml", "")
    write_text(tmp_path / ".ash.yaml", "extends: base.toml\nproject_name: child\n")

    config = resolve_config(source_dir=tmp_path)

    assert config.project_name == "child"
    reports = _reports(capture)
    assert len(reports) == 1, f"expected one report of the base; seen: {reports}"
    report = reports[0]
    assert "/base.toml, extended by " in report, (
        f"the base is not named by its path: {report}"
    )
    assert BASE_WORDING in report, (
        f"the extending file's settings are not said to apply: {report}"
    )
    assert "defaults apply" not in report, (
        f"a base is said to leave the defaults: {report}"
    )


def test_control_an_empty_root_says_the_defaults_apply_and_names_its_path(
    tmp_path, capture
):
    folder = tmp_path / "cfg"
    folder.mkdir()
    root = write_text(folder / ".ash.toml", "")

    resolve_config(config_path=root)

    reports = _reports(capture)
    assert len(reports) == 1, f"expected one report of the root; seen: {reports}"
    report = reports[0]
    expected = "/cfg/.ash.toml holds no settings, so the defaults apply."
    assert report.endswith(expected), f"the root is not reported as before: {report}"
    assert "<value>" not in report, f"the root is named <value>: {report}"
    assert "Base config" not in report, f"the root is worded as a base: {report}"
