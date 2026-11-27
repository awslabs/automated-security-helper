"""Environment references in a config file, and the order the refusals come in.

A reference the loader will not read is kept as written with a warning, an
unset one is refused naming the variable, and every refusal that protects the
reader (an alias, a delivered file's reference, an unset variable) comes before
the refusal of a repeated key. These cases pin what the loader does today.
"""

import io
import sys

import pytest
import yaml

from automated_security_helper.config.ash_config import (
    EnvReferenceNotResolved,
    load_config_yaml,
    load_yaml_config,
)
from automated_security_helper.config.config_sources import parse_config_text
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.exceptions import (
    ASHConfigEnvNotResolvedError,
    ASHConfigSourceError,
    ASHConfigUnparsedError,
    ASHConfigUnsetVariableError,
)
from tests.unit.data_loss.config_yaml_model.dl_config_documents import write_config
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

_SHELL_DEFAULT = "project_name: ${ASH_VAR_UNSET_X:-demo}\n"
_DASH_WARNING = "writes its default after ':-'"


def _resolve(tmp_path, monkeypatch, text):
    path = write_config(tmp_path, text)
    monkeypatch.chdir(tmp_path)
    return resolve_config(path, source_dir=tmp_path, fallback_to_default=False)


def _said(capture, *needles):
    """The messages of the WARNING records that hold every needle."""
    return [
        record.getMessage()
        for record in ash_warnings(capture)
        if all(needle in record.getMessage() for needle in needles)
    ]


def test_an_unlisted_variable_is_kept_as_written_with_a_warning(
    tmp_path, monkeypatch, capture
):
    monkeypatch.setenv("OTHER_PROJECT", "x")

    config = _resolve(tmp_path, monkeypatch, "project_name: ${OTHER_PROJECT}\n")

    assert config.project_name == "${OTHER_PROJECT}"
    assert_ash_warning_naming(capture, "OTHER_PROJECT")


def test_a_credential_shaped_variable_is_kept_as_written_with_a_warning(
    tmp_path, monkeypatch, capture
):
    name = "ASH_" + "API" + "_TOKEN"
    monkeypatch.setenv(name, "x")

    config = _resolve(tmp_path, monkeypatch, "project_name: ${" + name + "}\n")

    assert config.project_name == "${" + name + "}"
    assert_ash_warning_naming(capture, name)


def test_an_unset_variable_is_refused_naming_it_and_the_file(tmp_path, monkeypatch):
    monkeypatch.delenv("ASH_VAR_UNSET_X", raising=False)

    # The chain walk words an unset variable again without the environment, as a
    # plain source refusal that still names the variable and the file. The plain
    # type is how this route words it (config_sources._environment_blind_error);
    # the loader's own type is pinned by the loader-level case further down.
    with pytest.raises(ASHConfigSourceError) as excinfo:
        _resolve(tmp_path, monkeypatch, "project_name: ${ASH_VAR_UNSET_X}\n")

    assert "ASH_VAR_UNSET_X" in str(excinfo.value)
    assert ".ash.yaml" in str(excinfo.value)


def test_a_default_that_is_used_is_applied_with_a_warning(
    tmp_path, monkeypatch, capture
):
    monkeypatch.delenv("ASH_VAR_UNSET_X", raising=False)

    # The default is the text right after the colon. The shell's ":-" spelling
    # keeps its dash in the default and is pinned by the two cases below.
    config = _resolve(tmp_path, monkeypatch, "project_name: ${ASH_VAR_UNSET_X:demo}\n")

    assert config.project_name == "demo"
    assert_ash_warning_naming(capture, "ASH_VAR_UNSET_X")


def test_a_shell_style_default_keeps_its_dash_and_says_so_once(
    tmp_path, monkeypatch, capture
):
    monkeypatch.delenv("ASH_VAR_UNSET_X", raising=False)

    config = _resolve(tmp_path, monkeypatch, _SHELL_DEFAULT)

    # Everything after the colon is the default, so the dash is part of it.
    assert config.project_name == "-demo"
    assert len(_said(capture, _DASH_WARNING, "ASH_VAR_UNSET_X")) == 1
    assert len(_said(capture, "ASH_VAR_UNSET_X", "not set, using default value")) == 1


def test_a_shell_style_default_is_said_once_when_the_variable_is_set(
    tmp_path, monkeypatch, capture
):
    value = f"p-{CANARY}"
    monkeypatch.setenv("ASH_VAR_UNSET_X", value)

    config = _resolve(tmp_path, monkeypatch, _SHELL_DEFAULT)

    # The variable's own value is read, and the dash is still said to be wrong.
    assert config.project_name == value
    assert len(_said(capture, _DASH_WARNING, "ASH_VAR_UNSET_X")) == 1
    assert not _said(capture, "not set, using default value")
    assert_not_echoed(ash_messages(capture))


def test_a_delivered_file_that_reads_the_environment_is_refused_before_it_is_parsed(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ASH_VAR_V", "v")

    # The key is written twice, so a parse before the environment check would
    # refuse the repeat first, and this would be a different error.
    with pytest.raises(ASHConfigEnvNotResolvedError):
        parse_config_text(
            tmp_path / ".ash.yaml",
            "project_name: p\nproject_name: ${ASH_VAR_V}\n",
            refuse_env=lambda _path: True,
        )


@pytest.mark.parametrize("loader", ["scan", "fragment"])
def test_an_alias_is_refused_before_a_repeated_key_is(loader):
    text = "a: &x 1\nb: *x\na: 2\n"

    with pytest.raises(yaml.YAMLError) as excinfo:
        if loader == "scan":
            load_yaml_config(io.StringIO(text))
        else:
            load_config_yaml(text)

    assert "found the alias" in str(excinfo.value)


def test_a_reference_the_file_may_not_read_is_refused_before_a_repeated_key(
    monkeypatch,
):
    monkeypatch.setenv("ASH_VAR_V", "v")
    text = "project_name: p\nproject_name: ${ASH_VAR_V}\n"

    with pytest.raises(EnvReferenceNotResolved):
        load_yaml_config(io.StringIO(text), env="refuse")


def test_an_unset_variable_is_refused_before_a_repeated_key(monkeypatch):
    monkeypatch.delenv("ASH_VAR_UNSET_X", raising=False)
    text = "project_name: ${ASH_VAR_UNSET_X}\nproject_name: demo\n"

    with pytest.raises(ASHConfigUnsetVariableError):
        load_yaml_config(io.StringIO(text))


def test_a_value_nested_past_the_recursion_limit_is_refused_naming_the_file(tmp_path):
    depth = sys.getrecursionlimit() + 100
    text = "project_name: " + "[" * depth + "]" * depth + "\n"

    with pytest.raises(ASHConfigUnparsedError) as excinfo:
        parse_config_text(tmp_path / ".ash.yaml", text)

    assert ".ash.yaml" in str(excinfo.value)
