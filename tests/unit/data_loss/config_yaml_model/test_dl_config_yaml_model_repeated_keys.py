"""A configuration file that writes one key twice is refused, not read with the
last writing winning, and two keys that read as one are reported.

Every test starts from a valid document, writes ONE key a second time, and
checks that the load refuses it naming the file, the key and both lines, never
a value. The last group pins how a refusal shows the key it names: a key that
holds control characters on one clean line, a reference to the environment by
the reference and never by what it holds, and a slash as written.
"""

import io
import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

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
    refused = excinfo.value
    # What a command sets on a refusal it caught: the file it says it refused,
    # and a note. A rebuild that runs __init__ again leaves both behind.
    refused.ash_config_file = Path("named.ash.yaml")
    refused.__notes__ = ["a note the caller added"]

    for rebuilt in (
        copy.copy(refused),
        copy.deepcopy(refused),
        pickle.loads(pickle.dumps(refused)),
    ):
        assert str(rebuilt) == str(refused)
        assert rebuilt.repeat == refused.repeat
        assert rebuilt.ash_config_file == Path("named.ash.yaml")
        assert getattr(rebuilt, "__notes__", None) == ["a note the caller added"]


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


def test_one_resolution_says_a_collision_of_two_spellings_once(
    tmp_path, monkeypatch, capture
):
    text = yaml_text(DOCUMENT) + "labels:\n  yes: a\n  true: b\n"
    path = write_config(tmp_path, text)
    first, second = line_of(text, "yes:"), line_of(text, "true:")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    # The caches a resolution fills hold each file as the loader read it.
    reads: dict = {}

    config = resolve_config(
        path, source_dir=tmp_path, fallback_to_default=False, reads=reads, texts={}
    )

    said = _matching(capture, f"'yes' (line {first})", f"'true' (line {second})")
    assert len(said) == 1
    assert reads[path.resolve()]["labels"] == {True: "b"}
    assert survivors(config) == survivors_of(DOCUMENT)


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
        pytest.param(
            f"a:\n  <<:\n    x: 1\n    x: {CANARY}\n  x: 0\n",
            "x",
            3,
            4,
            id="a-merge-value-repeat-beside-the-parents-own-key",
        ),
        pytest.param(
            f"a:\n  <<:\n    - x: 1\n      x: {CANARY}\n    - x: 2\n",
            "x",
            3,
            4,
            id="a-merge-value-repeat-beside-a-sibling-merge-value",
        ),
    ],
)
def test_the_fragment_loader_names_the_key_and_both_lines_of_a_merge_repeat(
    text, key, first, again
):
    """Two ``<<`` keys in one mapping, and a repeat inside a merge value, are
    refused as a ConstructorError that names the key, the line of its first
    writing and the place of the second, and holds no value. That holds when
    the parent mapping, or another merge value, writes the same key too: the
    refusal is built from the document as written, before construction folds the
    merge values into their parent."""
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


# How a refusal shows the key it names. The pins below state properties of the
# text, not one spelling of an escape, so they hold for any rendering that keeps
# them.

_BACKSLASH = chr(92)

# The key is "head", a control character, an ANSI escape, "[31m", a newline, "mid",
# a delete and "tail". The document writes each of the four as an escape inside a
# double-quoted scalar, so the file holds only printable text and the loader
# decodes the characters.
_HOSTILE_KEY_PIECES = ("head", "[31m", "mid", "tail")
_HOSTILE_KEY_TEXT = (
    "head" + chr(1) + chr(27) + "[31m" + chr(10) + "mid" + chr(127) + "tail"
)
_HOSTILE_KEY_AS_WRITTEN = (
    f'"head{_BACKSLASH}x01{_BACKSLASH}x1b[31m{_BACKSLASH}nmid{_BACKSLASH}x7ftail"'
)


def _secret_shaped_value():
    """A token-shaped value that holds the canary, built here so that no
    secret-shaped literal sits in the source."""
    return f"ghp_{CANARY}{'x' * 28}"


def _refusal(route, text, tmp_path, monkeypatch):
    """The text of the refusal that ``route`` gives for the config ``text``.

    ``scan-loader`` is ``load_yaml_config``, ``fragment-loader`` is
    ``load_config_yaml``, and ``scan`` is ``resolve_config`` on a ``.ash.yaml``
    that holds the text, where the file is named.
    """
    if route == "scan-loader":
        with pytest.raises(_repeat_error()) as excinfo:
            load_yaml_config(io.StringIO(text))
    elif route == "fragment-loader":
        with pytest.raises(yaml.YAMLError) as excinfo:
            load_config_yaml(text)
    else:
        path = write_config(tmp_path, text)
        monkeypatch.chdir(tmp_path)
        with pytest.raises(ASHConfigSourceError) as excinfo:
            resolve_config(path, source_dir=tmp_path, fallback_to_default=False)
        assert ".ash.yaml" in str(excinfo.value)
    return str(excinfo.value)


def _assert_names_both_lines(route, refusal, first, again):
    if route == "fragment-loader":
        # The line of the first writing is in the problem text, and the place of the
        # second is in the error's marks.
        assert f"(first written at line {first})" in refusal
        assert f"line {again}, column" in refusal
    else:
        assert f"(lines {first} and {again})" in refusal


def _assert_the_hostile_key_is_shown_on_one_line(route, refusal):
    """The refusal holds no control character and shows every character of the
    key as something printable, in order, on one line.

    No control character means nothing below 0x20 (which holds the newline and the
    ESC that starts an ANSI sequence) and no 0x7f. The fragment loader's error is
    laid out by the parser as several lines (the context, the problem and the
    places): those breaks are the only ones it may hold, and the key sits on one of
    its lines.
    """
    kept = refusal.replace("\n", "") if route == "fragment-loader" else refusal
    controls = sorted({ord(c) for c in kept if ord(c) < 0x20 or ord(c) == 0x7F})
    assert not controls, f"code points {controls} in {refusal!r}"
    anchor = _HOSTILE_KEY_PIECES[1]
    lines = [line for line in refusal.split("\n") if anchor in line]
    assert len(lines) == 1, refusal
    # Each hostile character leaves something printable between the pieces of the
    # key, so none is dropped and the pieces stay in the order written.
    pattern = ".+?".join(re.escape(piece) for piece in _HOSTILE_KEY_PIECES)
    assert re.search(pattern, lines[0]), refusal


@pytest.mark.parametrize("route", ["scan-loader", "fragment-loader", "scan"])
def test_a_repeated_key_holding_control_characters_is_shown_on_one_line(
    tmp_path, monkeypatch, route
):
    key = _HOSTILE_KEY_AS_WRITTEN
    text = f"project_name: demo\n{key}: 1\n{key}: {CANARY}\n"
    first = line_of(text, '"head', 1)
    again = line_of(text, '"head', 2)
    # The control: the key really holds the characters no refusal may show raw.
    assert list(yaml.safe_load(f"{key}: 1\n")) == [_HOSTILE_KEY_TEXT]

    refusal = _refusal(route, text, tmp_path, monkeypatch)

    _assert_the_hostile_key_is_shown_on_one_line(route, refusal)
    _assert_names_both_lines(route, refusal, first, again)
    assert_not_echoed([refusal])


@pytest.mark.parametrize("route", ["scan-loader", "fragment-loader", "scan"])
def test_a_repeated_environment_reference_is_named_by_the_reference_alone(
    tmp_path, monkeypatch, capture, route
):
    secret = _secret_shaped_value()
    monkeypatch.setenv("ASH_VAR_K", secret)
    text = "project_name: demo\n${ASH_VAR_K}: 1\n${ASH_VAR_K}: 2\n"
    first = line_of(text, "${ASH_VAR_K}:", 1)
    again = line_of(text, "${ASH_VAR_K}:", 2)

    refusal = _refusal(route, text, tmp_path, monkeypatch)

    assert "'${ASH_VAR_K}'" in refusal
    _assert_names_both_lines(route, refusal, first, again)
    texts = [refusal, *ash_messages(capture)]
    assert_not_echoed(texts)
    assert_not_echoed(texts, secret)


@pytest.mark.parametrize("route", ["scan-loader", "fragment-loader"])
def test_a_repeated_key_holding_a_slash_is_named_as_written(
    tmp_path, monkeypatch, route
):
    text = "project_name: demo\na/b: 1\na/b: 2\n"
    first = line_of(text, "a/b:", 1)
    again = line_of(text, "a/b:", 2)

    refusal = _refusal(route, text, tmp_path, monkeypatch)

    assert "'a/b'" in refusal
    # The escape of a slash belongs to a segment of a pointer, not to a key's name.
    assert "a~1b" not in refusal
    _assert_names_both_lines(route, refusal, first, again)


@pytest.mark.parametrize("route", ["scan-loader", "fragment-loader"])
def test_a_repeat_under_a_parent_key_holding_a_slash_never_reads_as_a_path_of_two(
    tmp_path, monkeypatch, route
):
    text = "project_name: demo\na/b:\n  k: 1\n  k: 2\n"
    first = line_of(text, "k:", 1)
    again = line_of(text, "k:", 2)

    refusal = _refusal(route, text, tmp_path, monkeypatch)

    assert "'k'" in refusal
    _assert_names_both_lines(route, refusal, first, again)
    # A pointer's slash steps into a child, so the parent's own slash is written ~1
    # (RFC 6901): "/a/b" would name the child b of a mapping a.
    assert "/a/b" not in refusal
    if route == "scan-loader":
        assert "in the mapping at /a~1b" in refusal
