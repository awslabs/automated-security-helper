"""A configuration file that writes one key twice is refused, not read with the
last writing winning, and two keys that read as one are reported.

Every test starts from a valid document, writes ONE key a second time, and
checks that the load refuses it naming the file, the key and both lines, never
a value.
"""

import io
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from automated_security_helper.base.options import (
    reset_refused_tool_version_warnings,
)
from automated_security_helper.cli.config import config_app
from automated_security_helper.config.ash_config import (
    load_config_yaml,
    load_yaml_config,
)
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from tests.unit.data_loss.config_yaml_model.dl_config_documents import (
    DOCUMENT,
    line_of,
    survivors,
    survivors_of,
    write_config,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    cut_inside,
    yaml_text,
    yaml_text_with_repeated_key,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
    ash_messages,
)

pytestmark = pytest.mark.unit

runner = CliRunner()

_TOP = (
    "/global_settings",
    {
        "severity_threshold": "HIGH",
        "suppressions": [{"rule_id": "B999", "path": "dlcanary.py", "reason": "r"}],
    },
    "global_settings:",
    "key 'global_settings' appears more than once at the top level",
)
_NESTED = (
    "/global_settings/suppressions",
    [{"rule_id": "B105", "path": "dlcanary.py", "reason": "r"}],
    "suppressions:",
    "key 'suppressions' appears more than once in the mapping at /global_settings",
)
_PLUGIN = (
    "/scanners/bandit",
    {"enabled": False, "name": "dlcanary"},
    "bandit:",
    "key 'bandit' appears more than once in the mapping at /scanners",
)
_IN_ITEM = (
    "/global_settings/suppressions/1/reason",
    "dlcanary",
    "reason:",
    (
        "key 'reason' appears more than once in the mapping at "
        "/global_settings/suppressions/1"
    ),
)

_REPEATS = [
    pytest.param(*_TOP, id="repeated-key-top"),
    pytest.param(*_NESTED, id="repeated-key-nested"),
    pytest.param(*_PLUGIN, id="repeated-key-plugin"),
    pytest.param(*_IN_ITEM, id="repeated-key-in-item"),
]


@pytest.fixture(autouse=True)
def _warned_afresh():
    reset_refused_tool_version_warnings()
    yield
    reset_refused_tool_version_warnings()


def _repeat_error():
    """The error a loader raises for a repeated key.

    Looked up where a case needs it, so the module collects against a loader that
    does not define it, and each case then reports its own failure.
    """
    from automated_security_helper.config.ash_config import RepeatedConfigKeyError

    return RepeatedConfigKeyError


def _lines(text, needle):
    if needle == "reason:":
        # Every suppression writes a reason: the repeat is the one written
        # with the canary, and the first writing is the line before it.
        again = line_of(text, f"reason: {CANARY}")
        return again - 1, again
    return line_of(text, needle, 1), line_of(text, needle, 2)


@pytest.mark.parametrize("pointer, second, start, message", _REPEATS)
def test_a_repeated_key_in_a_scan_config_is_refused(
    tmp_path, monkeypatch, pointer, second, start, message
):
    text = yaml_text_with_repeated_key(DOCUMENT, pointer, second)
    path = write_config(tmp_path, text)
    first, again = _lines(text, start)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ASHConfigSourceError) as excinfo:
        resolve_config(path, source_dir=tmp_path, fallback_to_default=False)

    assert_refusal(excinfo, ASHConfigSourceError, ".ash.yaml", message)
    assert f"(lines {first} and {again})" in str(excinfo.value)
    assert_not_echoed([str(excinfo.value)])


def test_the_scan_loader_names_the_key_and_both_lines():
    text = yaml_text_with_repeated_key(DOCUMENT, _NESTED[0], _NESTED[1])
    first, again = _lines(text, "suppressions:")

    with pytest.raises(_repeat_error()) as excinfo:
        load_yaml_config(io.StringIO(text))

    assert isinstance(excinfo.value, ASHConfigSourceError)
    assert str(excinfo.value) == (
        "key 'suppressions' appears more than once in the mapping at "
        f"/global_settings (lines {first} and {again})"
    )
    assert excinfo.value.repeat.pointer == "/global_settings"
    assert_not_echoed([str(excinfo.value)])


@pytest.mark.parametrize("env", ["written", "keep", "resolve"])
def test_every_reading_mode_refuses_a_repeated_key(env):
    text = yaml_text_with_repeated_key(DOCUMENT, _NESTED[0], _NESTED[1])

    with pytest.raises(_repeat_error()) as excinfo:
        load_yaml_config(io.StringIO(text), env=env)

    assert "key 'suppressions' appears more than once" in str(excinfo.value)


def test_the_fragment_loader_refuses_a_repeated_key():
    text = yaml_text_with_repeated_key(DOCUMENT, _NESTED[0], _NESTED[1])
    first, again = _lines(text, "suppressions:")

    with pytest.raises(yaml.YAMLError) as excinfo:
        load_config_yaml(text)

    assert (
        f"found key 'suppressions' a second time (first written at line {first})"
        in (str(excinfo.value))
    )
    assert f"line {again}" in str(excinfo.value)
    assert_not_echoed([str(excinfo.value)])


def test_a_repeated_key_in_the_file_the_environment_names_is_refused(
    tmp_path, monkeypatch
):
    text = yaml_text_with_repeated_key(DOCUMENT, _NESTED[0], _NESTED[1])
    path = write_config(tmp_path, text)
    monkeypatch.setenv("ASH_CONFIG", str(path))
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ASHConfigSourceError) as excinfo:
        resolve_config(None, source_dir=tmp_path, fallback_to_default=False)

    assert_refusal(excinfo, ASHConfigSourceError, ".ash.yaml", "appears more than once")


def test_a_repeated_key_in_a_base_file_is_refused_naming_the_base(
    tmp_path, monkeypatch
):
    base_text = yaml_text_with_repeated_key(DOCUMENT, _NESTED[0], _NESTED[1])
    write_config(tmp_path, base_text, name="base.yaml")
    path = write_config(tmp_path, "extends: base.yaml\nproject_name: demo\n")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ASHConfigSourceError) as excinfo:
        resolve_config(path, source_dir=tmp_path, fallback_to_default=False)

    assert_refusal(excinfo, ASHConfigSourceError, "base.yaml", "appears more than once")


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("get", id="cli-get"),
        pytest.param("validate", id="cli-validate"),
        pytest.param("lint", id="cli-lint"),
    ],
)
def test_the_config_commands_refuse_a_repeated_key(tmp_path, monkeypatch, command):
    text = yaml_text_with_repeated_key(DOCUMENT, _NESTED[0], _NESTED[1])
    path = write_config(tmp_path, text)
    before = path.read_bytes()
    monkeypatch.chdir(tmp_path)
    args = [command, "--config", str(path)]
    if command == "get":
        args += ["--source-dir", str(tmp_path)]

    result = runner.invoke(config_app, args)

    assert result.exit_code == 3, result.output
    assert "appears more than once in the mapping at /global_settings" in result.output
    assert "global_settings" in result.output
    assert "project_name: demo" not in result.output
    assert_bytes_unchanged(path, before)


_SEVERITY_TWICE = (
    "/global_settings/severity_threshold",
    "HIGH",
    "severity_threshold:",
)


@pytest.mark.parametrize(
    "command",
    [
        pytest.param(["update", "--set", "project_name=x"], id="update-set"),
        pytest.param(["wizard"], id="wizard"),
        pytest.param(["lint", "--fix", "--non-interactive"], id="lint-fix"),
    ],
)
def test_the_commands_that_write_the_file_refuse_a_repeated_key(
    tmp_path, monkeypatch, command
):
    text = yaml_text_with_repeated_key(DOCUMENT, _SEVERITY_TWICE[0], "HIGH")
    path = write_config(tmp_path, text)
    before = path.read_bytes()
    first, again = _lines(text, _SEVERITY_TWICE[2])
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(
        config_app,
        [command[0], "--config", str(path), *command[1:]],
        input="\n" * 200,
    )

    assert result.exit_code == 3, result.output
    assert "appears more than once in the mapping at /global_settings" in result.output
    assert f"(lines {first} and {again})" in result.output
    assert_bytes_unchanged(path, before)


def test_a_repeat_written_inside_a_merge_value_is_refused_by_both_loaders():
    text = "a:\n  <<: {x: 1, x: 2}\n"

    with pytest.raises(_repeat_error()):
        load_yaml_config(io.StringIO(text))
    with pytest.raises(yaml.YAMLError):
        load_config_yaml(text)


def test_a_repeat_inside_one_of_a_list_of_merge_values_is_refused():
    text = "a:\n  <<: [{y: 1}, {x: 1, x: 2}]\n"

    with pytest.raises(yaml.YAMLError):
        load_config_yaml(text)


def test_the_repeat_error_survives_a_copy_and_a_pickle():
    import copy
    import pickle

    text = yaml_text_with_repeated_key(DOCUMENT, _NESTED[0], _NESTED[1])
    with pytest.raises(_repeat_error()) as excinfo:
        load_yaml_config(io.StringIO(text))

    for rebuilt in (
        copy.copy(excinfo.value),
        pickle.loads(pickle.dumps(excinfo.value)),
    ):
        assert str(rebuilt) == str(excinfo.value)
        assert rebuilt.repeat == excinfo.value.repeat


@pytest.mark.parametrize(
    "plain, needle",
    [
        pytest.param({"fail_on_findings": CANARY}, "fail_on_findings", id="wrong-type"),
        pytest.param(
            {"mcp_resource_management": {"max_concurrent_scans": 101}},
            "max_concurrent_scans",
            id="out-of-range",
        ),
    ],
)
def test_a_value_out_of_spec_beside_a_clean_document_is_refused(
    tmp_path, monkeypatch, plain, needle
):
    document = {**DOCUMENT, **plain}
    path = write_config(tmp_path, yaml_text(document))
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ASHConfigValidationError) as excinfo:
        resolve_config(path, source_dir=tmp_path, fallback_to_default=False)

    assert_refusal(excinfo, ASHConfigValidationError, needle)


def test_a_plain_number_written_as_a_project_name_is_refused(tmp_path, monkeypatch):
    text = yaml_text(DOCUMENT).replace("project_name: demo", "project_name: 0777")
    path = write_config(tmp_path, text)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ASHConfigValidationError) as excinfo:
        resolve_config(path, source_dir=tmp_path, fallback_to_default=False)

    assert_refusal(excinfo, ASHConfigValidationError, "project_name")


def test_bytes_that_are_not_utf8_are_refused_by_the_scan(tmp_path, monkeypatch):
    text = yaml_text(DOCUMENT).encode("utf-8").replace(b"demo", b"de\xff\xfemo", 1)
    path = tmp_path / ".ash.yaml"
    path.write_bytes(text)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ASHConfigValidationError) as excinfo:
        resolve_config(path, source_dir=tmp_path, fallback_to_default=False)

    assert ".ash.yaml" in str(excinfo.value)


def test_a_reference_that_resolves_onto_a_written_key_is_kept_and_reported(
    monkeypatch, capture
):
    monkeypatch.setenv("ASH_VAR_K", "project_name")
    monkeypatch.setenv("ASH_VAR_V", "v")
    text = "project_name: ${ASH_VAR_V}\n${ASH_VAR_K}: z\n"

    data = load_yaml_config(io.StringIO(text))

    assert data == {"project_name": "z"}
    record = assert_ash_warning_naming(capture, "${ASH_VAR_K}", "line 2", "line 1")
    assert "'project_name'" not in record.getMessage()


def test_two_spellings_of_one_value_are_kept_and_reported_by_both_loaders(capture):
    text = "labels:\n  yes: a\n  true: b\n"

    assert load_yaml_config(io.StringIO(text)) == {"labels": {True: "b"}}
    assert len(_matching(capture, "'yes' (line 2)", "'true' (line 3)")) == 1
    assert load_config_yaml(text) == {"labels": {True: "b"}}
    # The second reader says it too: one record for each of the two loads.
    assert len(_matching(capture, "'yes' (line 2)", "'true' (line 3)")) == 2


def test_a_collision_is_said_again_on_the_next_load(capture):
    text = "labels:\n  yes: a\n  true: b\n"

    load_config_yaml(text)
    load_config_yaml(text)

    assert len(_matching(capture, "'yes' (line 2)", "'true' (line 3)")) == 2


def test_a_collision_message_is_one_line_and_names_no_value(capture):
    text = f"labels:\n  yes: {CANARY}\n  true: {CANARY}\n"

    load_config_yaml(text)

    for record in ash_warnings(capture):
        assert "\n" not in record.getMessage()
    assert_not_echoed(ash_messages(capture))


def test_a_collision_names_a_file_whose_name_holds_a_newline_on_one_line(capture):
    from automated_security_helper.config.config_sources import named_text_stream

    text = f"labels:\n  yes: {CANARY}\n  true: {CANARY}\n"

    load_config_yaml(named_text_stream(text, Path("a\nb.yaml")))

    found = _matching(capture, "'yes' (line 2)", "'true' (line 3)")
    assert len(found) == 1
    message = found[0].getMessage()
    assert "b.yaml" in message
    assert all(ord(character) >= 0x20 for character in message), repr(message)
    assert_not_echoed([message])


@pytest.mark.parametrize("loader", ["scan", "fragment"])
def test_two_spellings_of_one_key_inside_a_merge_value_are_reported(capture, loader):
    text = "a:\n  <<:\n    yes: 1\n    true: 2\n"

    if loader == "scan":
        data = load_yaml_config(io.StringIO(text))
    else:
        data = load_config_yaml(text)

    assert data == {"a": {True: 2}}
    assert len(_matching(capture, "'yes' (line 3)", "'true' (line 4)")) == 1


def test_a_reference_that_resolves_onto_a_key_of_a_merge_value_is_reported(
    monkeypatch, capture
):
    monkeypatch.setenv("ASH_VAR_K", "x")
    text = "a:\n  <<:\n    x: 1\n    ${ASH_VAR_K}: 2\n"

    data = load_yaml_config(io.StringIO(text))

    assert data == {"a": {"x": 2}}
    record = assert_ash_warning_naming(capture, "${ASH_VAR_K}", "line 4", "line 3")
    assert "'x'" not in record.getMessage()


def test_an_explicit_key_beside_a_merged_one_is_not_reported(capture):
    text = "a:\n  <<:\n    x: 1\n  x: 2\n"

    assert load_yaml_config(io.StringIO(text)) == {"a": {"x": 2}}
    assert load_config_yaml(text) == {"a": {"x": 2}}
    assert_no_ash_warning(capture)


def _matching(capture, *needles):
    return [
        r
        for r in ash_warnings(capture)
        if all(needle in r.getMessage() for needle in needles)
    ]


def test_a_document_with_no_repeat_loads_as_it_always_did(
    tmp_path, monkeypatch, capture
):
    text = yaml_text(DOCUMENT)
    path = write_config(tmp_path, text)
    monkeypatch.chdir(tmp_path)

    assert load_yaml_config(io.StringIO(text)) == yaml.safe_load(text)
    assert load_config_yaml(text) == yaml.safe_load(text)
    config = resolve_config(path, source_dir=tmp_path, fallback_to_default=False)

    assert survivors(config) == survivors_of(DOCUMENT)
    assert_no_ash_warning(capture)


def test_a_merge_key_is_not_a_repeat():
    text = "a:\n  <<: {x: 1, y: 2}\n  x: 3\n"

    assert load_config_yaml(text) == {"a": {"x": 3, "y": 2}}
    assert load_yaml_config(io.StringIO(text)) == {"a": {"x": 3, "y": 2}}


def test_a_number_and_a_text_with_the_same_spelling_are_a_repeat():
    text = "1: a\n'1': b\n"

    with pytest.raises(_repeat_error()):
        load_yaml_config(io.StringIO(text))
    with pytest.raises(yaml.YAMLError):
        load_config_yaml(text)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("a:\n  <<: {x: 1}\n  <<: {y: 2}\n", id="two-merge-keys"),
        pytest.param(
            "a:\n  <<: {x: 1}\n  <<: {x: 2}\n", id="two-merge-values-sharing-a-key"
        ),
        pytest.param("s: !!set {a, b, a}\n", id="a-set-member-twice"),
    ],
)
def test_documents_the_old_reader_loaded_are_refused_now(text):
    """A recorded behavior change: these loaded before, with the second
    writing merged or dropped. Both writings are now one repeated key, for the
    scan loader and for the fragment loader alike."""
    with pytest.raises(_repeat_error()):
        load_yaml_config(io.StringIO(text))
    with pytest.raises(yaml.YAMLError):
        load_config_yaml(text)


@pytest.mark.parametrize(
    "text, key, first, again",
    [
        pytest.param(
            f"a:\n  <<: {{x: 1}}\n  <<: {{y: {CANARY}}}\n",
            "<<",
            2,
            3,
            id="two-merge-keys",
        ),
        pytest.param(
            f"a:\n  <<: {{x: 1}}\n  <<: {{x: {CANARY}}}\n",
            "<<",
            2,
            3,
            id="two-merge-values-sharing-a-key",
        ),
        pytest.param(
            f"a:\n  <<: {{x: 1, x: {CANARY}}}\n",
            "x",
            2,
            2,
            id="a-repeat-inside-a-merge-value",
        ),
        pytest.param(
            f"a:\n  <<:\n    x: 1\n    x: {CANARY}\n",
            "x",
            3,
            4,
            id="a-repeat-inside-a-block-style-merge-value",
        ),
        pytest.param(
            f"a:\n  <<: [{{y: 1}}, {{x: 1, x: {CANARY}}}]\n",
            "x",
            2,
            2,
            id="a-repeat-inside-one-of-a-list-of-merge-values",
        ),
    ],
)
def test_the_fragment_loader_names_the_key_and_both_lines_of_a_merge_repeat(
    text, key, first, again
):
    """Two ``<<`` keys in one mapping, and a repeat inside a merge value, are
    refused as a ConstructorError that names the key, the line of its first
    writing and the place of the second, and holds no value."""
    with pytest.raises(yaml.YAMLError) as excinfo:
        load_config_yaml(text)

    message = str(excinfo.value)
    assert f"found key '{key}' a second time (first written at line {first})" in message
    assert f"line {again}, column" in message
    assert_not_echoed([message])


def test_a_document_cut_inside_a_value_is_refused_by_the_scan(tmp_path, monkeypatch):
    quoted = yaml_text(DOCUMENT).replace("project_name: demo", 'project_name: "demo"')
    path = write_config(tmp_path, cut_inside(quoted, "demo"))
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ASHConfigValidationError) as excinfo:
        resolve_config(path, source_dir=tmp_path, fallback_to_default=False)

    assert_refusal(
        excinfo, ASHConfigValidationError, ".ash.yaml", "could not be parsed"
    )


def test_a_repeated_key_does_not_echo_the_second_value(tmp_path, monkeypatch, capture):
    second = {"enabled": False, "name": CANARY}
    text = yaml_text_with_repeated_key(DOCUMENT, "/scanners/bandit", second)
    path = write_config(tmp_path, text)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ASHConfigSourceError) as excinfo:
        resolve_config(path, source_dir=tmp_path, fallback_to_default=False)

    assert_not_echoed([str(excinfo.value)] + ash_messages(capture))
