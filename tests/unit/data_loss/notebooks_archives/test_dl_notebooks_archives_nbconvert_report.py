"""nbconvert says a notebook does not validate and still exits 0.

nbconvert converts what it can read of such a notebook and leaves out the rest.
The converted file is kept, as before. A cell that nbformat names and ASH cannot
read as a cell is one nbconvert leaves out, so its code reached no scanner and
the notebook is recorded as converted only in part. A cell ASH reads as a cell is
rendered whole, so the place is named in a warning that claims no missing code.
The child is a double: nothing here starts nbconvert.
"""

from pathlib import Path

import pytest

from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text,
    json_text_with_lone_surrogate_at,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_mapping_survives,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.notebooks_archives.dl_converter_world import (
    JUPYTER,
    code_text,
    converted_by_source,
    direct_route,
    jupyter_converter,
    nbconvert_double,
    notebook,
    plugin_context,
    use_scan_set,
    uv_route,
    write_files,
)

pytestmark = [pytest.mark.unit, pytest.mark.usefixtures("no_tool_probes")]

FIRST = "analysis/first.ipynb"
MIDDLE = "analysis/middle.ipynb"
LAST = "analysis/last.ipynb"

FIRST_NB = notebook("first", ["first_a = 1\n", "first_b = 2\n", "first_c = 3\n"])
MIDDLE_NB = notebook("middle", ["middle_a = 1\n", "middle_b = 2\n", "middle_c = 3\n"])
LAST_NB = notebook("last", ["last_a = 1\n", "last_b = 2\n", "last_c = 3\n"])

# A format 3 notebook keeps its cells under worksheets. nbformat numbers them after
# the upgrade, which gathers every worksheet's cells in one list: the second
# worksheet's second cell is /cells/2.
FORMAT_3_NB = {
    "worksheets": [
        {
            "cells": [
                {
                    "cell_type": "code",
                    "input": ["a = 1\n"],
                    "language": "python",
                    "metadata": {},
                    "outputs": [],
                }
            ]
        },
        {
            "cells": [
                {
                    "cell_type": "code",
                    "input": ["b = 2\n"],
                    "language": "python",
                    "metadata": {},
                    "outputs": [],
                },
                {
                    "cell_type": "code",
                    "input": ["c = 3\n"],
                    "language": "python",
                    "metadata": {},
                    "outputs": [],
                },
            ]
        },
    ],
    "metadata": {},
    "nbformat": 3,
    "nbformat_minor": 0,
}


def _run(tmp_path, monkeypatch, middle_text, runner, route=direct_route):
    context = plugin_context(tmp_path, monkeypatch)
    paths = write_files(
        context,
        {
            FIRST: json_text(FIRST_NB),
            MIDDLE: middle_text,
            LAST: json_text(LAST_NB),
        },
    )
    use_scan_set(monkeypatch, JUPYTER, paths)
    converter = jupyter_converter(context)
    started = route(monkeypatch, converter, runner)
    converter.convert()
    assert started == []
    # Every launch came through the route the case set up, not the other one.
    taken = "uv" if route is uv_route else "direct"
    assert runner.routes and set(runner.routes) == {taken}, runner.routes
    return context, converter


def _siblings(context):
    converted = converted_by_source(context)
    assert_mapping_survives(
        {FIRST: code_text(FIRST_NB), LAST: code_text(LAST_NB)},
        {name: text for name, text in converted.items() if name != MIDDLE},
        bad_key=None,
    )
    return converted


def _in_part(converter, cell="/cells/1"):
    """The one record of a notebook converted only in part."""
    (failed,) = converter.failed_inputs
    assert failed.path == MIDDLE
    assert failed.kind == "input"
    assert not failed.accepted
    assert failed.reason == (
        f"it was converted only in part: nbformat reports {cell} invalid and ASH "
        "cannot read it as a cell, so its code may be missing from the converted file"
    )
    return failed


def test_control_a_clean_run_is_converted_with_no_warning(
    tmp_path, monkeypatch, capture
):
    runner = nbconvert_double()
    context, converter = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB), runner)

    converted = _siblings(context)
    assert converted[MIDDLE] == code_text(MIDDLE_NB)
    assert converter.failed_inputs == []
    assert_no_ash_warning(capture)


def test_nbconvert_never_runs_in_the_scanned_tree(tmp_path, monkeypatch):
    runner = nbconvert_double()
    context, _ = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB), runner)

    assert len(runner.cwds) == 3
    for cwd, staged in zip(runner.cwds, runner.staged_paths):
        assert cwd is not None
        assert str(cwd) == str(staged.parent)
        assert str(context.source_dir) not in str(cwd)


# A cell nbformat reports that ASH cannot read as a cell: nbconvert leaves it out of
# the converted file. (id, injection, converted text)
LEFT_OUT = {
    "wrong-type": (
        lambda: with_value_at(MIDDLE_NB, "/cells/1/source", 5),
        "middle_a = 1\nmiddle_c = 3\n",
    ),
    "missing-field": (
        lambda: without_member(MIDDLE_NB, "/cells/1/cell_type"),
        "middle_a = 1\nmiddle_c = 3\n",
    ),
    "bad-enum": (
        lambda: with_value_at(MIDDLE_NB, "/cells/1/cell_type", CANARY),
        "middle_a = 1\nmiddle_c = 3\n",
    ),
}

# A cell nbformat reports that ASH reads as a cell: nbconvert renders it whole.
KEPT = {
    "out-of-range": lambda: with_value_at(MIDDLE_NB, "/cells/1/execution_count", -1),
    "unknown-field": lambda: {
        **MIDDLE_NB,
        "cells": [
            MIDDLE_NB["cells"][0],
            {**MIDDLE_NB["cells"][1], "dl_extra": True},
            MIDDLE_NB["cells"][2],
        ],
    },
}


@pytest.mark.parametrize("case", list(LEFT_OUT), ids=list(LEFT_OUT))
def test_a_cell_nbconvert_leaves_out_is_a_failed_input_beside_the_kept_notebook(
    case, tmp_path, monkeypatch, capture
):
    build, converted_text = LEFT_OUT[case]
    runner = nbconvert_double(reported=(1,), dropped=(1,))
    context, converter = _run(tmp_path, monkeypatch, json_text(build()), runner)

    converted = _siblings(context)
    # The converted file stays and is scanned: its other cells reached the scanners.
    assert converted[MIDDLE] == converted_text
    failed = _in_part(converter)
    assert_ash_warning_naming(capture, MIDDLE, "/cells/1")
    assert_not_echoed(ash_messages(capture) + [failed.reason])


@pytest.mark.parametrize("case", list(KEPT), ids=list(KEPT))
def test_a_cell_nbconvert_renders_whole_is_kept_and_the_place_is_named(
    case, tmp_path, monkeypatch, capture
):
    runner = nbconvert_double(reported=(1,))
    context, converter = _run(tmp_path, monkeypatch, json_text(KEPT[case]()), runner)

    converted = _siblings(context)
    assert converted[MIDDLE] == code_text(MIDDLE_NB)
    assert converter.failed_inputs == []
    record = assert_ash_warning_naming(
        capture, MIDDLE, "first at /cells/1", "reads as a cell"
    )
    # The warning names the place and claims no missing code.
    message = record.getMessage()
    assert "missing" not in message and "lack" not in message
    assert_not_echoed(ash_messages(capture))


def test_a_report_that_names_no_cell_is_still_said(tmp_path, monkeypatch, capture):
    runner = nbconvert_double(bare_report=True)
    context, converter = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB), runner)

    _siblings(context)
    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "did not name")
    assert_not_echoed(ash_messages(capture))


def test_a_report_that_names_a_place_outside_the_cells_claims_no_missing_code(
    tmp_path, monkeypatch, capture
):
    runner = nbconvert_double(outside=True)
    context, converter = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB), runner)

    converted = _siblings(context)
    assert converted[MIDDLE] == code_text(MIDDLE_NB)
    assert converter.failed_inputs == []
    record = assert_ash_warning_naming(capture, MIDDLE, "outside its cells")
    message = record.getMessage()
    assert "/cells/" not in message
    assert "missing" not in message and "lack" not in message
    assert_not_echoed(ash_messages(capture))


def test_the_uv_route_names_the_cell_too(tmp_path, monkeypatch, capture):
    runner = nbconvert_double(reported=(1,), dropped=(1,))
    middle = json_text(with_value_at(MIDDLE_NB, "/cells/1/cell_type", CANARY))
    context, converter = _run(tmp_path, monkeypatch, middle, runner, route=uv_route)

    converted = _siblings(context)
    assert converted[MIDDLE] == "middle_a = 1\nmiddle_c = 3\n"
    _in_part(converter)
    assert_ash_warning_naming(capture, MIDDLE, "/cells/1")
    assert_not_echoed(ash_messages(capture))


def test_a_cell_position_inside_the_printed_value_is_not_read_as_a_place(
    tmp_path, monkeypatch, capture
):
    # nbformat prints the offending value under its location line, and a cell's code
    # can hold text shaped like another cell's position.
    runner = nbconvert_double(
        reported=(1,), dropped=(1,), printed=CANARY + "['cells'][2]"
    )
    middle = json_text(with_value_at(MIDDLE_NB, "/cells/1/cell_type", CANARY))
    context, converter = _run(tmp_path, monkeypatch, middle, runner)

    _siblings(context)
    failed = _in_part(converter)
    for message in ash_messages(capture) + [failed.reason]:
        assert "/cells/2" not in message
    assert_not_echoed(ash_messages(capture) + [failed.reason])


def test_a_run_that_wrote_no_output_is_recorded_and_not_reported_as_converted(
    tmp_path, monkeypatch, capture
):
    runner = nbconvert_double(reported=(1,), dropped=(1,), writes_nothing=True)
    middle = json_text(with_value_at(MIDDLE_NB, "/cells/1/cell_type", CANARY))
    context, converter = _run(tmp_path, monkeypatch, middle, runner)

    converted = _siblings(context)
    assert MIDDLE not in converted
    (failed,) = converter.failed_inputs
    assert failed.path == MIDDLE
    assert failed.reason == "nbconvert exited 0 but wrote no output"
    assert failed.kind == "tool"
    assert_ash_warning_naming(capture, MIDDLE, "wrote no output")
    # nbformat's report names /cells/1, but nothing of this notebook was converted.
    assert not [message for message in ash_messages(capture) if "/cells/1" in message]
    assert_not_echoed(ash_messages(capture))


def _bare_converter(tmp_path, monkeypatch):
    context = plugin_context(tmp_path, monkeypatch)
    return jupyter_converter(context), str(Path(context.source_dir) / MIDDLE)


def _report_naming(cell):
    """What the converter reads from nbformat's stderr when it names one cell, built
    without a launch. The type is read when a case runs, so a converter without it
    fails these cases alone."""
    from automated_security_helper.plugin_modules.ash_builtin.converters.jupyter_converter import (
        _InvalidReport,
    )

    return _InvalidReport((cell,), False)


def test_a_format_3_cell_is_numbered_as_nbformat_numbers_it_after_the_upgrade(
    tmp_path, monkeypatch, capture
):
    converter, path = _bare_converter(tmp_path, monkeypatch)
    nb = with_value_at(FORMAT_3_NB, "/worksheets/1/cells/1/cell_type", CANARY)

    converter._report_invalid_notebook(path, nb, _report_naming(2))

    (failed,) = converter.failed_inputs
    assert failed.path == MIDDLE
    assert failed.kind == "input"
    assert "/cells/2" in failed.reason
    assert "format 3" in failed.reason
    assert_not_echoed(ash_messages(capture) + [failed.reason])


def test_a_format_3_code_cell_reads_as_a_cell_by_its_input(
    tmp_path, monkeypatch, capture
):
    converter, path = _bare_converter(tmp_path, monkeypatch)

    converter._report_invalid_notebook(path, FORMAT_3_NB, _report_naming(2))

    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "first at /cells/2", "format 3")


def test_a_cell_number_the_notebook_has_no_cell_for_is_not_read_as_a_cell(
    tmp_path, monkeypatch
):
    converter, path = _bare_converter(tmp_path, monkeypatch)

    converter._report_invalid_notebook(path, MIDDLE_NB, _report_naming(9))

    (failed,) = converter.failed_inputs
    assert failed.kind == "input"
    assert "/cells/9" in failed.reason


def test_a_cell_nbconvert_cannot_write_is_a_failed_input_naming_the_notebook(
    tmp_path, monkeypatch, capture
):
    # No case sets the exit code: the double exits 1 because the copy of the notebook
    # it is given holds a lone surrogate, as nbconvert does when it writes the
    # converted file. Were the surrogate never to reach the copy, the notebook would
    # convert and this would fail.
    runner = nbconvert_double()
    middle = json_text_with_lone_surrogate_at(MIDDLE_NB, "/cells/1/source/0")
    context, converter = _run(tmp_path, monkeypatch, middle, runner)

    converted = _siblings(context)
    assert MIDDLE not in converted
    (failed,) = converter.failed_inputs
    assert failed.path == MIDDLE
    assert failed.reason == "nbconvert exited with code 1"
    assert failed.kind == "tool"
    assert_ash_warning_naming(capture, MIDDLE)


def test_a_non_zero_exit_stays_a_failed_input_for_that_notebook_alone(
    tmp_path, monkeypatch, capture
):
    runner = nbconvert_double(exit_code=1, reported=(1,))
    context, converter = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB), runner)

    converted = _siblings(context)
    assert MIDDLE not in converted
    (failed,) = converter.failed_inputs
    assert failed.path == MIDDLE
    assert failed.reason == "nbconvert exited with code 1"
