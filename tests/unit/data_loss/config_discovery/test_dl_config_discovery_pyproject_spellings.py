"""A pyproject.toml that does not parse but declares an ASH table is refused
naming the table's line, whichever way TOML lets its keys be written; a broken
file with no ASH table is still skipped."""

import sys

import pytest

from automated_security_helper.config.resolve_config import (
    find_config_file,
    resolve_config,
)
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    cut_inside,
    json_escape_of,
    LONE_SURROGATE,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_refusal,
)

pytestmark = pytest.mark.unit

REFUSED = (ASHConfigValidationError, ASHConfigSourceError)
B = chr(92)

HEADERS = {
    "H0-plain": "[tool.ash]",
    "H1-short-escape": '[tool."' + B + 'u0061sh"]',
    "H2-long-escape": '[tool."' + B + 'U00000061sh"]',
    "H3-escaped-tool": '["t' + B + 'u006Fol".ash]',
}

BODY = """\
project_name = "dl-demo"
fail_on_findings = false
global_settings = { severity_threshold = "LOW" }
"""


def _text(header, body=BODY):
    return (
        '[project]\nname = "demo"\nversion = "0.1.0"\n\n'
        "[tool.ruff]\nline-length = 100\n\n" + header + "\n" + body
    )


def _line_of(text, needle):
    for number, line in enumerate(text.split("\n"), start=1):
        if needle in line:
            return number
    raise AssertionError(needle)


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _repo(tmp_path, text):
    repo = tmp_path / "repo"
    repo.mkdir()
    write_text(repo / "pyproject.toml", text)
    return repo


@pytest.mark.parametrize("header", list(HEADERS.values()), ids=list(HEADERS))
def test_control_a_parsable_file_loads_with_every_sibling(tmp_path, capture, header):
    repo = _repo(tmp_path, _text(header))

    config = resolve_config(source_dir=repo)

    assert config.project_name == "dl-demo"
    assert config.fail_on_findings is False
    assert config.global_settings.severity_threshold == "LOW"
    assert_no_ash_warning(capture)


def _broken(kind, header):
    text = _text(header)
    if kind == "truncated":
        return cut_inside(text, '"dl-demo"')
    if kind == "repeated-key":
        return text + 'project_name = "again"\n'
    if kind == "lone-surrogate":
        return text.replace('"dl-demo"', '"dl' + json_escape_of(LONE_SURROGATE) + '"')
    raise AssertionError(kind)


@pytest.mark.parametrize("kind", ["truncated", "repeated-key", "lone-surrogate"])
@pytest.mark.parametrize("header", list(HEADERS.values()), ids=list(HEADERS))
def test_a_file_that_does_not_parse_is_refused_naming_the_table_line(
    tmp_path, header, kind
):
    text = _broken(kind, header)
    repo = _repo(tmp_path, text)
    line = _line_of(text, header)

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(
        excinfo,
        REFUSED,
        f"pyproject.toml [tool.ash] (line {line})",
        "could not be parsed",
    )


def test_out_of_range_an_integer_past_the_digit_limit_is_refused_under_an_escape(
    tmp_path,
):
    limit = sys.get_int_max_str_digits()
    if limit == 0:
        pytest.skip("this interpreter has no limit on the digits of an integer")
    header = HEADERS["H1-short-escape"]
    text = _text(header, BODY + "dl_number = " + "9" * (limit + 1) + "\n")
    repo = _repo(tmp_path, text)

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(
        excinfo,
        REFUSED,
        f"pyproject.toml [tool.ash] (line {_line_of(text, header)})",
        "could not be parsed (ValueError)",
    )


def test_an_escaped_ash_key_under_a_bare_tool_table_is_refused(tmp_path):
    text = (
        '[project\nname = "demo"\n\n[tool]\n"'
        + B
        + 'u0061sh" = { fail_on_findings = false }\n'
    )
    repo = _repo(tmp_path, text)

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(excinfo, REFUSED, "could not be parsed")


def test_missing_field_a_broken_file_with_no_ash_table_is_skipped(tmp_path, capture):
    repo = _repo(tmp_path, "[project\nname = 'broken'\n")

    assert find_config_file(repo) is None
    assert_no_ash_warning(capture)


def test_bad_enum_an_upper_case_ash_key_is_not_the_ash_table(tmp_path):
    repo = _repo(tmp_path, '[project]\nname = "demo\n\n[tool.ASH]\nx = 1\n')

    assert find_config_file(repo) is None


@pytest.mark.parametrize(
    "text",
    [
        "[tool." + chr(39) + B + "u0061sh" + chr(39) + ']\nname = "demo\n',
        'tool = { black = { line-length = 100 } }\n[project]\nash = 1\nname = "demo\n',
        'tool = { black = { note = "ash = 1" } }\n[project]\nname = "demo\n',
    ],
    ids=["literal-string-key", "ash-under-project", "text-inside-a-string"],
)
def test_a_broken_file_whose_text_only_looks_like_the_table_is_skipped(tmp_path, text):
    repo = _repo(tmp_path, text)

    assert find_config_file(repo) is None


@pytest.mark.parametrize(
    "block",
    [
        "tool = {\n  ash = { fail_on_findings = false }\n}\n",
        (
            "tool = {\n  black = { line-length = 100 },\n"
            "  ash = { fail_on_findings = false }\n}\n"
        ),
        "tool = {\n  ash.fail_on_findings = false\n}\n",
    ],
    ids=["ash-first", "ash-after-another-tool", "dotted-ash-key"],
)
def test_an_ash_key_in_an_inline_table_over_several_lines_is_refused(tmp_path, block):
    text = block + '[project]\nname = "demo\n'
    repo = _repo(tmp_path, text)
    line = _line_of(text, "ash")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(
        excinfo,
        REFUSED,
        f"pyproject.toml [tool.ash] (line {line})",
        "could not be parsed",
    )


def test_an_inline_table_over_several_lines_without_ash_is_skipped(tmp_path):
    # The last entry holds an `ash` key one table down, under `ruff`: not the
    # `tool.ash` table, so the broken file is skipped.
    text = (
        'tool = {\n  black = { note = "ash = 1" },\n  # ash = 2\n'
        '  ruff = { ash = 3 }\n}\n[project]\nname = "demo\n'
    )
    repo = _repo(tmp_path, text)

    assert find_config_file(repo) is None


def test_an_entry_after_a_missing_comma_is_read_as_an_entry(tmp_path):
    text = (
        "tool = {\n"
        "  black = { line-length = 88 }\n"
        "  ash = { fail_on_findings = false }\n"
        "}\n"
    )
    repo = _repo(tmp_path, text)
    line = _line_of(text, "ash")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(
        excinfo,
        REFUSED,
        f"pyproject.toml [tool.ash] (line {line})",
        "could not be parsed",
    )


def test_behind_another_source_the_broken_table_is_named(tmp_path, capture):
    repo = tmp_path / "repo"
    repo.mkdir()
    write_text(repo / ".ash.yaml", "project_name: from-yaml\n")
    write_text(
        repo / "pyproject.toml",
        cut_inside(_text(HEADERS["H1-short-escape"]), '"dl-demo"'),
    )

    config = resolve_config(source_dir=repo)

    assert config.project_name == "from-yaml"
    assert_ash_warning_naming(
        capture, "pyproject.toml", "takes precedence", "could not be read"
    )
