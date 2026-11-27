"""A JSON document for ``--cli-json-input`` with one path value out of spec: the
command refuses the document naming the key, and never ends in a traceback.

Driven through Typer's runner in-process; the throwaway command only records
what it was given.
"""

import enum
import sys
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from automated_security_helper.cli.json_input import CliJsonInputCommand
from automated_security_helper.cli.main import app as main_app
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_not_echoed

pytestmark = pytest.mark.unit

_PANEL_BORDER = str.maketrans("", "", "│╭╮╰╯─")


class Fmt(str, enum.Enum):
    text = "text"
    json = "json"


DOC = {
    "source_dir": "src",
    "history": "hist",
    "output_dir": "out",
    "output_format": "text",
}


def flat(output: str) -> str:
    return "".join(output.translate(_PANEL_BORDER).split())


def build_app(captured: dict) -> typer.Typer:
    demo = typer.Typer()

    @demo.command(cls=CliJsonInputCommand)
    def run(
        source_dir: Path = typer.Option(Path("."), "--source-dir"),
        history: Path = typer.Option(Path("."), "--history"),
        output_dir: Path = typer.Option(Path("."), "--output-dir"),
        output_format: Fmt = typer.Option(Fmt.text, "--output-format"),
    ):
        captured.update(
            source_dir=source_dir,
            history=history,
            output_dir=output_dir,
            output_format=output_format,
        )

    @demo.command()
    def other():
        pass

    return demo


def invoke(path: Path):
    captured: dict = {}
    result = CliRunner().invoke(
        build_app(captured), ["run", "--cli-json-input", str(path)]
    )
    return result, captured


def invoke_text(tmp_path: Path, text: str):
    return invoke(write_text(tmp_path / "params.json", text))


def assert_refused(result, captured, *needles: str) -> None:
    assert result.exit_code == 2, result.output
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(
        result.exception
    )
    assert captured == {}
    text = flat(result.output)
    for needle in needles:
        assert flat(needle) in text, text
    assert_not_echoed([result.output])


def test_the_unmutated_document_is_read_whole(tmp_path):
    result, captured = invoke_text(tmp_path, json_text(DOC))
    assert result.exit_code == 0, result.output
    assert captured == {
        "source_dir": Path("src"),
        "history": Path("hist"),
        "output_dir": Path("out"),
        "output_format": Fmt.text,
    }
    assert "invalid value" not in result.output


@pytest.mark.parametrize(
    "number",
    [
        pytest.param(0, id="wrong-type-open-descriptor"),
        pytest.param(3.5, id="wrong-type-float"),
    ],
)
def test_a_number_for_a_path_is_refused_naming_the_key(tmp_path, number):
    result, captured = invoke_text(
        tmp_path, json_text(with_value_at(DOC, "/history", number))
    )
    assert_refused(
        result,
        captured,
        "invalid value for key 'history'",
        "expected a JSON string for a path, not a number",
    )


def test_a_boolean_for_a_path_is_refused(tmp_path):
    result, captured = invoke_text(
        tmp_path, json_text(with_value_at(DOC, "/history", True))
    )
    assert_refused(
        result, captured, "a JSON boolean is only accepted for a true/false parameter"
    )


def test_an_object_for_a_path_is_refused(tmp_path):
    result, captured = invoke_text(
        tmp_path, json_text(with_value_at(DOC, "/history", {"a": 1}))
    )
    assert_refused(result, captured, "expected a string, number or boolean")


def test_a_misspelled_enum_value_is_refused_naming_the_key(tmp_path):
    result, captured = invoke_text(
        tmp_path, json_text(with_value_at(DOC, "/output_format", "jsn"))
    )
    assert_refused(result, captured, "invalid value for key 'output_format'")


def test_a_huge_number_for_a_path_is_refused_naming_the_key(tmp_path):
    result, captured = invoke_text(
        tmp_path, json_text(with_value_at(DOC, "/history", 10**30))
    )
    assert_refused(result, captured, "invalid value for key 'history'")


def test_nan_is_refused_as_not_json(tmp_path):
    text = json_text(with_value_at(DOC, "/history", 0)).replace(": 0,", ": NaN,")
    result, captured = invoke_text(tmp_path, text)
    assert_refused(result, captured, "is not valid JSON", "NaN is not a JSON number")


@pytest.mark.parametrize(
    "value",
    ["hist" + chr(0) + "x", CANARY + chr(0)],
    ids=["bad-path-nul", "bad-path-nul-canary"],
)
def test_a_nul_in_a_path_is_refused_naming_the_key(tmp_path, value):
    result, captured = invoke_text(
        tmp_path, json_text(with_value_at(DOC, "/history", value))
    )
    assert_refused(
        result,
        captured,
        "invalid value for key 'history'",
        "the path holds a character no file name can hold here",
    )


@pytest.mark.skipif(
    sys.platform == "win32", reason="Windows file names can hold lone surrogates"
)
def test_a_lone_surrogate_in_a_path_is_refused_naming_the_key(tmp_path):
    result, captured = invoke_text(
        tmp_path, json_text_with_lone_surrogate_at(DOC, "/history")
    )
    assert_refused(
        result,
        captured,
        "invalid value for key 'history'",
        "the path holds a character no file name can hold here",
    )


def test_undecodable_bytes_are_refused_as_unreadable(tmp_path):
    data = json_text(DOC).encode("utf-8").replace(b"hist", b"hist" + UNDECODABLE_UTF8)
    result, captured = invoke(write_bytes(tmp_path / "params.json", data))
    assert_refused(result, captured, "--cli-json-input: cannot read")


def test_a_repeated_key_is_refused_naming_it(tmp_path):
    text = json_text_with_repeated_member(DOC, "/history", "other")
    result, captured = invoke_text(tmp_path, text)
    assert_refused(
        result, captured, "is not valid JSON", "key 'history' appears more than once"
    )


def test_a_document_cut_inside_a_value_is_refused_as_not_json(tmp_path):
    result, captured = invoke_text(tmp_path, cut_inside(json_text(DOC), '"hist"'))
    assert_refused(result, captured, "is not valid JSON")


def test_an_unknown_key_is_refused_by_name(tmp_path):
    result, captured = invoke_text(
        tmp_path, json_text(with_member(DOC, "", "colour", "blue"))
    )
    assert_refused(result, captured, "unknown key 'colour' in")


def test_a_number_for_the_trend_history_is_refused_before_any_history_is_read(
    tmp_path, monkeypatch
):
    def must_not_run(*args, **kwargs):
        pytest.fail("the history was read although the document was refused")

    monkeypatch.setattr(
        "automated_security_helper.cli.trend.runs_and_recorded_from_history",
        must_not_run,
    )
    path = write_text(tmp_path / "params.json", json_text({"history": 0}))
    result = CliRunner().invoke(
        main_app, ["results", "trend", "--cli-json-input", str(path)]
    )
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert "history" in result.output


def test_a_document_nested_past_the_parser_is_refused(tmp_path):
    text = '{"history": ' + "[" * 100000 + "]" * 100000 + "}"
    result, captured = invoke_text(tmp_path, text)
    assert_refused(result, captured, "is not valid JSON", "nested too deeply to parse")
