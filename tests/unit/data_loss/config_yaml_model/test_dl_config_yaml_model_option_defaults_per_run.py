"""An option value replaced by its default is warned about once per resolution.

A plugin option that is not valid is replaced by the option's default with one
warning. Each resolution of the configuration says so once, so a second scan in
the same process (an MCP server runs many) is told again, and the validations
that follow inside one resolution stay quiet. Each case resolves the same file
twice and expects one warning from each resolution.

The scope covers the options checked while the configuration resolves, which
are the typed plugin sections. An option of a plugin that is not a typed section
(the AWS reporters, a plugin loaded from a module) is checked when the plugin
is built, outside the scope, and its warning is said once per process; the two
cases that build the Bedrock reporter's options pin that, and what entering a
scope around a whole scan would give.

The config validator's file check loads the file and then resolves it again to
judge ``ash_plugin_modules``. It runs in one scope of its own, so a bad option
is warned about once by it, whether or not that second resolution runs.
"""

import pytest

from automated_security_helper.config.config_validator import ConfigValidator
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


def _document_with(section, name, settings):
    plain = document()
    plain[section].setdefault(name, {}).update(settings)
    return plain


def _resolve(tmp_path, monkeypatch, plain):
    path = write_config(tmp_path, yaml_text(plain))
    monkeypatch.chdir(tmp_path)
    return resolve_config(path, source_dir=tmp_path, fallback_to_default=False)


def _count(capture, needle):
    return len([r for r in ash_warnings(capture) if needle in r.getMessage()])


@pytest.mark.parametrize(
    "section, name, settings, needle",
    [
        pytest.param(
            "scanners",
            "bandit",
            {"options": {"tool_version": 1.7}},
            "scanners.bandit.options.tool_version",
            id="wrong-type",
        ),
        pytest.param(
            "scanners",
            "semgrep",
            {"options": {"tool_version": f"latest-{CANARY}"}},
            "options.tool_version",
            id="bad-enum",
        ),
        pytest.param(
            "reporters",
            "html",
            {"extension": "a/b"},
            "reporters.html.extension",
            id="bad-path",
        ),
    ],
)
def test_a_second_resolution_of_a_bad_option_warns_again(
    tmp_path, monkeypatch, capture, section, name, settings, needle
):
    plain = _document_with(section, name, settings)

    _resolve(tmp_path, monkeypatch, plain)
    after_first = _count(capture, needle)
    config = _resolve(tmp_path, monkeypatch, plain)
    after_second = _count(capture, needle)

    assert after_first == 1
    assert after_second == 2
    assert survivors(config)["suppressions"] == survivors_of(DOCUMENT)["suppressions"]
    assert_not_echoed(ash_messages(capture))


def test_resolutions_inside_one_scope_warn_once_in_total(
    tmp_path, monkeypatch, capture
):
    from automated_security_helper.base.options import warning_scope

    plain = _document_with("scanners", "bandit", {"options": {"tool_version": 1.7}})
    needle = "scanners.bandit.options.tool_version"

    with warning_scope():
        _resolve(tmp_path, monkeypatch, plain)
        _resolve(tmp_path, monkeypatch, plain)

    assert _count(capture, needle) == 1


@pytest.mark.parametrize(
    "modules, resolved_again",
    [
        pytest.param(("not_a_plugin_module",), True, id="with-a-plugin-module-check"),
        pytest.param((), False, id="without-one"),
    ],
)
def test_a_file_check_warns_about_a_bad_option_once(
    tmp_path, monkeypatch, capture, modules, resolved_again
):
    plain = _document_with("scanners", "bandit", {"options": {"tool_version": 1.7}})
    path = write_config(tmp_path, yaml_text(plain))
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)

    check = ConfigValidator.check_config_file(
        path, source_dir=tmp_path, additional_plugin_modules=modules
    )

    # The entry is refused by the plugin-module check, which resolves the file a
    # second time before it judges the entries, and with none named that check
    # does not run. So a refusal here shows the second resolution happened.
    refused = [error for error in check.errors if "ash_plugin_modules" in error]
    assert bool(refused) == resolved_again
    assert _count(capture, "scanners.bandit.options.tool_version") == 1


_BEDROCK_FILE = "reporters.bedrock-summary-reporter.options.output_file"


def test_an_option_checked_when_the_plugin_is_built_is_warned_once_per_process(
    capture,
):
    """The limit of the per-resolution scope.

    A reporter that is not a typed section of the configuration keeps its plain
    mapping through resolution and is checked when it is built, outside any
    scope: the default replaces the value, and the warning is said once for the
    process, so a later scan in the same process is told nothing.
    """
    from automated_security_helper.plugin_modules.ash_aws_plugins.bedrock_summary_reporter import (
        BedrockSummaryReporterConfigOptions,
    )

    first = BedrockSummaryReporterConfigOptions(output_file="a/b")
    second = BedrockSummaryReporterConfigOptions(output_file="a/b")

    default = BedrockSummaryReporterConfigOptions.model_fields["output_file"].default
    assert first.output_file == default
    assert second.output_file == default
    assert _count(capture, _BEDROCK_FILE) == 1


def test_an_option_checked_when_the_plugin_is_built_is_warned_once_per_scope(capture):
    """What a scope entered around the whole scan gives such a plugin."""
    from automated_security_helper.base.options import warning_scope
    from automated_security_helper.plugin_modules.ash_aws_plugins.bedrock_summary_reporter import (
        BedrockSummaryReporterConfigOptions,
    )

    for _ in range(2):
        with warning_scope():
            BedrockSummaryReporterConfigOptions(output_file="a/b")
            BedrockSummaryReporterConfigOptions(output_file="a/b")

    assert _count(capture, _BEDROCK_FILE) == 2


def test_a_document_with_valid_options_warns_about_none(tmp_path, monkeypatch, capture):
    _resolve(tmp_path, monkeypatch, document())
    _resolve(tmp_path, monkeypatch, document())

    assert_no_ash_warning(capture)
