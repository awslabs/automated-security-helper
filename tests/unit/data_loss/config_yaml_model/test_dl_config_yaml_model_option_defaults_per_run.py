"""An option value replaced by its default is warned about once per resolution.

A plugin option that is not valid is replaced by the option's default with one
warning. The warning is remembered for the life of the process, so a second
resolution of the same configuration in one process (an MCP server runs many
scans in one process) replaces the value again and says nothing. These cases
measure that: each resolves the same file twice and counts the warnings.
"""

import pytest

from automated_security_helper.base.options import (
    reset_refused_tool_version_warnings,
)
from automated_security_helper.config.resolve_config import resolve_config
from tests.unit.data_loss.config_yaml_model.dl_config_documents import (
    DOCUMENT,
    document,
    survivors,
    survivors_of,
    write_config,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, yaml_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _warned_afresh():
    reset_refused_tool_version_warnings()
    yield
    reset_refused_tool_version_warnings()


def _document_with(section, name, options):
    plain = document()
    plain[section][name]["options"] = options
    return plain


def _resolve(tmp_path, monkeypatch, plain):
    path = write_config(tmp_path, yaml_text(plain))
    monkeypatch.chdir(tmp_path)
    return resolve_config(path, source_dir=tmp_path, fallback_to_default=False)


def _count(capture, needle):
    return len([r for r in ash_warnings(capture) if needle in r.getMessage()])


@pytest.mark.parametrize(
    "section, name, options, needle",
    [
        pytest.param(
            "scanners",
            "bandit",
            {"tool_version": 1.7},
            "scanners.bandit.options.tool_version",
            id="wrong-type",
        ),
        pytest.param(
            "scanners",
            "semgrep",
            {"tool_version": f"latest-{CANARY}"},
            "options.tool_version",
            id="bad-enum",
        ),
        pytest.param(
            "reporters",
            "html",
            {"extension": "a/b"},
            "extension",
            id="bad-path",
        ),
    ],
)
def test_a_second_resolution_of_a_bad_option_warns_again(
    tmp_path, monkeypatch, capture, section, name, options, needle
):
    plain = _document_with(section, name, options)

    _resolve(tmp_path, monkeypatch, plain)
    after_first = _count(capture, needle)
    config = _resolve(tmp_path, monkeypatch, plain)
    after_second = _count(capture, needle)

    assert after_first == 1
    assert after_second == 2
    assert survivors(config)["suppressions"] == survivors_of(DOCUMENT)["suppressions"]
    assert_not_echoed(ash_messages(capture))


def test_a_document_with_valid_options_warns_about_none(tmp_path, monkeypatch, capture):
    _resolve(tmp_path, monkeypatch, document())
    _resolve(tmp_path, monkeypatch, document())

    assert_no_ash_warning(capture)
