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

from automated_security_helper.base.options import (
    reset_refused_tool_version_warnings,
)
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
from tests.unit.data_loss.dl_kit.dl_oracle import assert_ash_warning_naming

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _warned_afresh():
    reset_refused_tool_version_warnings()
    yield
    reset_refused_tool_version_warnings()


def _resolve(tmp_path, monkeypatch, text):
    path = write_config(tmp_path, text)
    monkeypatch.chdir(tmp_path)
    return resolve_config(path, source_dir=tmp_path, fallback_to_default=False)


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
    # plain source refusal that still names the variable and the file.
    with pytest.raises(ASHConfigSourceError) as excinfo:
        _resolve(tmp_path, monkeypatch, "project_name: ${ASH_VAR_UNSET_X}\n")

    assert "ASH_VAR_UNSET_X" in str(excinfo.value)
    assert ".ash.yaml" in str(excinfo.value)


def test_a_default_that_is_used_is_applied_with_a_warning(
    tmp_path, monkeypatch, capture
):
    monkeypatch.delenv("ASH_VAR_UNSET_X", raising=False)

    # The loader reads the text after the colon as the default, so the dash of
    # ":-" is part of it (the loader says so in its own warning).
    config = _resolve(tmp_path, monkeypatch, "project_name: ${ASH_VAR_UNSET_X:demo}\n")

    assert config.project_name == "demo"
    assert_ash_warning_naming(capture, "ASH_VAR_UNSET_X")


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
