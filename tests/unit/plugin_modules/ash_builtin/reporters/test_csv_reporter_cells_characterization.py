# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the CSV writes for each kind of cell, pinned cell by cell.

The expected rows are written out by hand, from the format's rules rather than
from a run: a text cell has each CI command form broken and a leading formula
character quoted; an integer or a boolean is written as Python prints it and is
never quoted (``-3`` stays a number); a missing or null value is an empty cell;
a text with a lone surrogate comes back as it went in; the workspace columns lead
in workspace mode. These were run against the loop that built the rows one cell at
a time before they were run against the frame projection that replaced it.
"""

import csv
from io import StringIO
from unittest.mock import MagicMock, patch

import pytest

from automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter import (
    CsvReporter,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def csv_reporter(test_plugin_context):
    return CsvReporter(context=test_plugin_context)


def _model(*dumps):
    model = MagicMock()
    findings = []
    for dump in dumps:
        finding = MagicMock()
        finding.is_finding = True
        finding.model_dump.return_value = dump
        findings.append(finding)
    model.to_flat_vulnerabilities.return_value = findings
    return model


FIRST = {
    "id": "V1",
    "title": "=1+1",
    "description": "x\n::add-mask::s",
    "severity": "HIGH",
    "scanner": "bandit",
    "line_start": 12,
    "line_end": 2**70,
    "is_suppressed": False,
    "code_snippet": "\ud800tail",
    "package_version": None,
    "tags": ["a", "b"],
    "ratio": 1.5,
}

SECOND = {
    "id": "V2",
    "title": "-5",
    "description": "##[error]x",
    "severity": "LOW",
    "line_start": -3,
    "is_suppressed": True,
    "code_snippet": "\t=tab",
    "extra_key_not_in_the_header": "dropped",
}


def test_every_kind_of_cell_is_written_as_the_format_says(csv_reporter):
    text = csv_reporter.report(_model(FIRST, SECOND))

    assert "\r" not in text
    assert text.endswith("\n")
    rows = list(csv.reader(StringIO(text)))
    # The verdict column follows the fields of the first finding.
    assert rows[0] == [*FIRST, "is_finding"]
    assert rows[1] == [
        "V1",
        "'=1+1",
        "x\n\\x3a:add-mask::s",
        "HIGH",
        "bandit",
        "12",
        str(2**70),
        "False",
        "\ud800tail",
        "",
        "['a', 'b']",
        "1.5",
        "True",
    ]
    assert rows[2] == [
        "V2",
        "'-5",
        "\\x23#[error]x",
        "LOW",
        "",
        "-3",
        "",
        "True",
        "'\t=tab",
        "",
        "",
        "",
        "True",
    ]
    assert len(rows) == 3


def test_a_workspace_scan_leads_with_the_project_and_the_row_type(csv_reporter):
    dump = {
        "id": "V1",
        "workspace_project": "@proj",
        "title": "t",
        "line_start": 7,
    }
    with (
        patch(
            "automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter.is_workspace_scan",
            return_value=True,
        ),
        patch(
            "automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter.skipped_projects",
            return_value=[],
        ),
    ):
        rows = list(csv.reader(StringIO(csv_reporter.report(_model(dump)))))

    assert rows == [
        [
            "workspace_project",
            "workspace_row_type",
            "id",
            "title",
            "line_start",
            "is_finding",
        ],
        ["'@proj", "finding", "V1", "t", "7", "True"],
    ]


def test_a_cell_is_written_from_the_text_it_was_given_not_its_wire_form(
    csv_reporter,
):
    """A non-ASCII cell has the command check made on the text it is, and comes
    back unchanged: it goes through a frame column as UTF-8 bytes, and the check
    is made on the text before that."""
    dump = {"id": "V1", "description": "\u00e9\n\u00a0::x", "title": "\u00a0=a"}
    rows = list(csv.reader(StringIO(csv_reporter.report(_model(dump)))))

    # U+00A0 is whitespace to the check, so the "::" after it is a line start; a
    # title that begins with it does not begin with a formula character.
    assert rows[1] == ["V1", "\u00e9\n\u00a0\\x3a:x", "\u00a0=a", "True"]


def test_a_json_column_breaks_a_command_form_as_json_and_a_text_column_as_text():
    import json

    from automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter import (
        cell_frame,
    )
    from automated_security_helper.utils.frame_text import unwire

    form = "##vso[task.complete]"
    raw = json.dumps({"a": form, "b": "\\" + form})
    frame = cell_frame(
        [{"raw_data": raw, "duplicate_sources": json.dumps([form]), "title": form}],
        ["raw_data", "duplicate_sources", "title"],
    )

    ((raw_cell, sources_cell, title_cell),) = [
        [unwire(c) for c in row] for row in frame.iter_rows()
    ]
    # JSON's escape for the number sign, built from parts.
    escape = chr(92) + "u0023"
    assert escape + "#vso[task.complete]" in raw_cell
    assert "##vso[" not in raw_cell and "##vso[" not in sources_cell
    assert json.loads(raw_cell) == json.loads(raw)
    assert json.loads(sources_cell) == [form]
    # A column that does not hold JSON keeps the break it has always had.
    assert title_cell == "\\x23#vso[task.complete]"


def test_a_json_column_writes_the_line_ends_json_leaves_raw_as_escapes():
    import json

    from automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter import (
        cell_frame,
    )
    from automated_security_helper.utils.frame_text import unwire

    # NEL, the line separator and the paragraph separator each end a line for a
    # reader that splits text into lines, and each is valid raw inside a JSON string.
    ends = chr(0x85) + chr(0x2028) + chr(0x2029)
    raw = '{"a": "' + ends + '::x"}'
    frame = cell_frame([{"raw_data": raw}], ["raw_data"])

    ((cell,),) = [[unwire(c) for c in row] for row in frame.iter_rows()]
    # JSON's own escapes for the three, built from parts.
    escapes = "".join(chr(92) + "u" + digits for digits in ("0085", "2028", "2029"))
    assert cell == '{"a": "' + escapes + '::x"}'
    assert json.loads(cell) == json.loads(raw)


def test_a_value_in_a_json_column_that_is_not_json_text_is_broken_as_any_cell_is():
    from automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter import (
        cell_frame,
    )
    from automated_security_helper.utils.frame_text import unwire

    value = "x\n::warning::x"
    frame = cell_frame([{"raw_data": value, "title": value}], ["raw_data", "title"])

    ((raw_cell, title_cell),) = [[unwire(c) for c in row] for row in frame.iter_rows()]
    assert title_cell == "x\n\\x3a:warning::x"
    assert raw_cell == title_cell


def test_a_raw_data_cell_with_line_ends_is_json_and_holds_no_command_form(tmp_path):
    import json

    from automated_security_helper.base.plugin_context import PluginContext
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.config.default_config import get_default_config
    from automated_security_helper.models.asharp_model import AshAggregatedResults
    from automated_security_helper.plugin_modules.ash_builtin.reporters.flatjson_reporter import (
        FlatJSONReporter,
    )
    from automated_security_helper.schemas.sarif_schema_model import SarifReport
    from automated_security_helper.utils.terminal_text import commands_broken

    # NEL, the line separator and the paragraph separator each stay raw in the
    # JSON a result is dumped as, and a "::" after each is a line start to a reader
    # that splits text into lines.
    message = (
        "a"
        + chr(0x2028)
        + "::add-mask::x"
        + chr(0x85)
        + "::warning::y"
        + chr(0x2029)
        + "::error::z"
    )
    result = {"ruleId": "R-LINE-ENDS", "level": "warning", "message": {"text": message}}
    model = AshAggregatedResults()
    model.ash_config = get_default_config()
    model.sarif = SarifReport.model_validate(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "bandit"}}, "results": [result]}],
        }
    )
    context = PluginContext(
        source_dir=tmp_path, output_dir=tmp_path, config=AshConfig(project_name="rows")
    )

    (csv_row,) = csv.DictReader(StringIO(CsvReporter(context=context).report(model)))
    flat_text = FlatJSONReporter(context=context).report(model)
    (flat_row,) = json.loads(flat_text)["findings"]

    cell = csv_row["raw_data"]
    assert json.loads(flat_row["raw_data"])["message"]["text"] == message
    assert json.loads(cell) == json.loads(flat_row["raw_data"])
    assert commands_broken(cell) == cell


def test_the_cell_frame_has_one_string_column_per_field_and_one_row_per_finding():
    import polars as pl

    from automated_security_helper.plugin_modules.ash_builtin.reporters.csv_reporter import (
        ROW_TYPE_COLUMN,
        cell_frame,
    )
    from automated_security_helper.utils.frame_text import unwire

    frame = cell_frame(
        [{"a": "=x", "n": -3}, {"a": None}, {"a": "\ud800"}],
        [ROW_TYPE_COLUMN, "a", "n"],
    )

    assert frame.shape == (3, 3)
    assert set(frame.dtypes) == {pl.String}
    assert [[unwire(c) for c in row] for row in frame.iter_rows()] == [
        ["finding", "'=x", "-3"],
        ["finding", "", ""],
        ["finding", "\ud800", ""],
    ]
