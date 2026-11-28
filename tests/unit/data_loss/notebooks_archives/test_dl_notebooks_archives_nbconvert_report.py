"""nbconvert says a notebook does not validate and still exits 0.

nbconvert converts what it can read of such a notebook and leaves out the rest, and
the converted file is kept, as before. The converted file says what was left out: a
cell that may hold code and whose source is not in it is code no scanner saw, so the
notebook is recorded as converted only in part, whether or not nbformat's report
names the cell (it names only the first error it finds). When every such cell is in
the file, the report is a warning that names the place. The child is a double:
nothing here starts nbconvert.
"""

from pathlib import Path

import pytest

from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text,
    json_text_with_lone_surrogate_at,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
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

# What a warning says when every cell that may hold code is in the converted file.
EVERY_CELL = "every cell that may hold code is in the converted file"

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


def _says_every_cell_is_present(capture):
    """The warnings that say every cell that may hold code is in the converted file."""
    return [message for message in captured_messages(capture) if EVERY_CELL in message]


def _in_part(converter, cells="/cells/1", *, several=False, upgraded=False):
    """The one record of a notebook converted only in part."""
    (failed,) = converter.failed_inputs
    assert failed.path == MIDDLE
    assert failed.kind == "input"
    assert not failed.accepted
    said = (
        "it was converted only in part: nbformat reports it invalid and the "
        f"converted file does not hold the source of {cells}, so "
        f"{'their' if several else 'its'} code may be missing from it"
    )
    if upgraded:
        # nbformat numbered the cells after the upgrade, and the reason says so.
        assert failed.reason.startswith(said + "; ")
        assert "format 3" in failed.reason
    else:
        assert failed.reason == said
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


# A cell nbformat reports that nbconvert leaves out of the converted file. (id,
# injection, converted text)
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

# A cell nbformat reports that nbconvert writes whole: its source is in the file.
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
    # A cell is missing, so no warning says every cell is in the file.
    assert _says_every_cell_is_present(capture) == []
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
    # The warning names the place, and says what the converted file was checked for:
    # every cell that may hold code is in it.
    assert_ash_warning_naming(capture, MIDDLE, "first at /cells/1", EVERY_CELL)
    assert_not_echoed(ash_messages(capture))


def test_a_well_formed_cell_nbconvert_leaves_out_is_a_failed_input(
    tmp_path, monkeypatch, capture
):
    # nbformat names the cell for an extra key, which says nothing about whether its
    # code was written: the converted file does, and it lacks the cell.
    runner = nbconvert_double(reported=(1,), dropped=(1,))
    context, converter = _run(
        tmp_path, monkeypatch, json_text(KEPT["unknown-field"]()), runner
    )

    converted = _siblings(context)
    assert converted[MIDDLE] == "middle_a = 1\nmiddle_c = 3\n"
    failed = _in_part(converter)
    assert_ash_warning_naming(capture, MIDDLE, "/cells/1")
    assert _says_every_cell_is_present(capture) == []
    assert_not_echoed(ash_messages(capture) + [failed.reason])


def test_a_cell_with_a_type_nbformat_rejects_is_kept_when_its_source_is_in_the_file(
    tmp_path, monkeypatch, capture
):
    # nbformat names the cell for its type, and this nbconvert wrote its code anyway:
    # nothing was lost, so the report is a warning and nothing is recorded.
    runner = nbconvert_double(reported=(1,), kept=(1,))
    middle = json_text(with_value_at(MIDDLE_NB, "/cells/1/cell_type", CANARY))
    context, converter = _run(tmp_path, monkeypatch, middle, runner)

    converted = _siblings(context)
    assert converted[MIDDLE] == code_text(MIDDLE_NB)
    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "first at /cells/1", EVERY_CELL)
    assert_not_echoed(ash_messages(capture))


# nbformat reports the first error it finds and no other, so a cell nbconvert leaves
# out can come after the place the report names. How the first error is reported,
# as the double's options.
FIRST_ERROR = {
    "a-cell-that-is-well-formed": {"reported": (0,)},
    "a-place-outside-the-cells": {"outside": True},
    "no-place": {"bare_report": True},
}


def _two_errors() -> dict:
    """The middle notebook with an extra key in its first cell, which nbformat
    reports first, and a cell type nbconvert does not know in its last, which it
    leaves out without a word."""
    document = with_value_at(MIDDLE_NB, "/cells/2/cell_type", CANARY)
    return with_member(document, "/cells/0", "dl_extra", True)


@pytest.mark.parametrize("case", list(FIRST_ERROR), ids=list(FIRST_ERROR))
def test_a_cell_left_out_after_the_first_error_is_a_failed_input_naming_it(
    case, tmp_path, monkeypatch, capture
):
    runner = nbconvert_double(dropped=(2,), **FIRST_ERROR[case])
    context, converter = _run(tmp_path, monkeypatch, json_text(_two_errors()), runner)

    converted = _siblings(context)
    # The first two cells were converted. The last one is the code no scanner saw.
    assert converted[MIDDLE] == "middle_a = 1\nmiddle_b = 2\n"
    failed = _in_part(converter, "/cells/2")
    assert "/cells/0" not in failed.reason
    assert_ash_warning_naming(capture, MIDDLE, "/cells/2")
    # No warning says every cell is in the file: the last one is not.
    assert _says_every_cell_is_present(capture) == []
    assert_not_echoed(ash_messages(capture) + [failed.reason])


# What a cell nbconvert never writes holds: lines a code cell's exemptions would let
# through, which the converted file lacks because nbconvert dropped the whole cell.
UNWRITTEN_LINES = {
    "a-cell-magic-then-a-plain-line": ["%%capture\n", f"key = '{CANARY}'\n"],
    "only-magic-and-shell-lines": ["%matplotlib inline\n", f"!echo {CANARY}\n"],
}


@pytest.mark.parametrize("lines", list(UNWRITTEN_LINES), ids=list(UNWRITTEN_LINES))
@pytest.mark.parametrize("kind", ["an-unknown-type", "no-type"])
def test_a_dropped_cell_of_no_defined_type_is_a_failed_input_even_with_magic_lines(
    kind, lines, tmp_path, monkeypatch, capture
):
    # nbconvert writes no cell whose type the format does not define, or that has
    # none, so it rewrote nothing in this one: the exemptions for the magic and shell
    # lines of a code cell do not apply, and the cell is code no scanner saw.
    if kind == "no-type":
        document = without_member(MIDDLE_NB, "/cells/1/cell_type")
    else:
        document = with_value_at(MIDDLE_NB, "/cells/1/cell_type", CANARY)
    document = with_value_at(document, "/cells/1/source", UNWRITTEN_LINES[lines])
    runner = nbconvert_double(reported=(1,), dropped=(1,))
    context, converter = _run(tmp_path, monkeypatch, json_text(document), runner)

    converted = _siblings(context)
    assert converted[MIDDLE] == "middle_a = 1\nmiddle_c = 3\n"
    failed = _in_part(converter)
    assert_ash_warning_naming(capture, MIDDLE, "/cells/1")
    assert _says_every_cell_is_present(capture) == []
    assert_not_echoed(ash_messages(capture) + [failed.reason])


def test_a_report_that_names_no_cell_is_still_said(tmp_path, monkeypatch, capture):
    runner = nbconvert_double(bare_report=True)
    context, converter = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB), runner)

    _siblings(context)
    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "did not name", EVERY_CELL)
    assert_not_echoed(ash_messages(capture))


def test_a_report_that_names_a_place_outside_the_cells_is_said_and_names_no_cell(
    tmp_path, monkeypatch, capture
):
    runner = nbconvert_double(outside=True)
    context, converter = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB), runner)

    converted = _siblings(context)
    assert converted[MIDDLE] == code_text(MIDDLE_NB)
    assert converter.failed_inputs == []
    record = assert_ash_warning_naming(capture, MIDDLE, "outside its cells", EVERY_CELL)
    assert "/cells/" not in record.getMessage()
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
    for message in captured_messages(capture) + [failed.reason]:
        assert "/cells/2" not in message
    assert_not_echoed(ash_messages(capture) + [failed.reason])


def _printed_place(cell):
    """Text a printed value can hold that reads as a place: a cell's position as
    nbformat writes it, and a whole location line written in the middle of a line."""
    return f"{CANARY}['cells'][{cell}] On instance['cells'][{cell}]"


def test_a_printed_cell_position_is_not_a_cell_the_warning_names(
    tmp_path, monkeypatch, capture
):
    # Every cell is in the converted file, so the report is only a warning, and it
    # names the one cell of nbformat's location line. The value nbformat prints, in
    # its first line and under that location line, holds another cell's position.
    runner = nbconvert_double(reported=(1,), printed=_printed_place(2))
    context, converter = _run(
        tmp_path, monkeypatch, json_text(KEPT["unknown-field"]()), runner
    )

    converted = _siblings(context)
    assert converted[MIDDLE] == code_text(MIDDLE_NB)
    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "first at /cells/1", EVERY_CELL)
    assert not [
        message for message in captured_messages(capture) if "/cells/2" in message
    ]
    assert_not_echoed(ash_messages(capture))


def test_a_printed_cell_number_the_notebook_has_no_cell_for_is_not_recorded(
    tmp_path, monkeypatch, capture
):
    # The notebook has three cells and every one is in the converted file. A number
    # past the last cell in nbformat's location line would be recorded as a cell the
    # notebook has none for; the same number in the printed value places nothing.
    runner = nbconvert_double(reported=(1,), printed=_printed_place(9))
    context, converter = _run(
        tmp_path, monkeypatch, json_text(KEPT["unknown-field"]()), runner
    )

    converted = _siblings(context)
    assert converted[MIDDLE] == code_text(MIDDLE_NB)
    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "first at /cells/1", EVERY_CELL)
    assert not [
        message for message in captured_messages(capture) if "/cells/9" in message
    ]
    assert_not_echoed(ash_messages(capture))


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
    assert not [
        message for message in captured_messages(capture) if "/cells/1" in message
    ]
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

    # The converted file holds the first two cells' code and lacks the third's.
    converter._report_invalid_notebook(path, nb, _report_naming(2), "a = 1\nb = 2\n")

    failed = _in_part(converter, "/cells/2", upgraded=True)
    assert_not_echoed(ash_messages(capture) + [failed.reason])


def test_a_format_3_code_cell_is_looked_for_by_its_input(
    tmp_path, monkeypatch, capture
):
    converter, path = _bare_converter(tmp_path, monkeypatch)

    converter._report_invalid_notebook(
        path, FORMAT_3_NB, _report_naming(2), "a = 1\nb = 2\nc = 3\n"
    )

    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "first at /cells/2", "format 3")


def test_a_cell_number_the_notebook_has_no_cell_for_is_a_failed_input(
    tmp_path, monkeypatch
):
    converter, path = _bare_converter(tmp_path, monkeypatch)

    converter._report_invalid_notebook(
        path, MIDDLE_NB, _report_naming(9), code_text(MIDDLE_NB)
    )

    _in_part(converter, "/cells/9")


def test_a_notebook_that_loses_many_cells_names_the_first_and_counts_the_rest(
    tmp_path, monkeypatch
):
    # The bound is read when the case runs, so a converter without one fails here.
    from automated_security_helper.plugin_modules.ash_builtin.converters.jupyter_converter import (
        _MAX_LISTED_CELLS,
    )

    extra = 5
    converter, path = _bare_converter(tmp_path, monkeypatch)
    many = notebook(
        "many", [f"line_{n} = {n}\n" for n in range(_MAX_LISTED_CELLS + extra)]
    )

    converter._report_invalid_notebook(path, many, _report_naming(0), "")

    listed = ", ".join(f"/cells/{n}" for n in range(_MAX_LISTED_CELLS))
    _in_part(converter, f"{listed} and {extra} more", several=True)


def _missing(converted, cells, *, upgraded=False):
    """The numbers of the cells the converter finds missing from the text of a
    converted file, asked without a launch. The function is read when a case runs,
    so a converter without it fails these cases alone."""
    from automated_security_helper.plugin_modules.ash_builtin.converters.jupyter_converter import (
        _cells_missing_from,
    )

    return _cells_missing_from(converted, cells, upgraded)


def _code(*lines):
    return {"cell_type": "code", "source": [f"{line}\n" for line in lines]}


# (cells, the converted file's text, the numbers of the cells missing from it)
MISSING = {
    "every-cell-is-in-the-file": (
        [_code("a = 1"), _code("b = 2")],
        "a = 1\nb = 2\n",
        [],
    ),
    "a-cell-the-file-lacks": (
        [_code("a = 1"), _code("b = 2"), _code("c = 3")],
        "a = 1\nc = 3\n",
        [1],
    ),
    "a-cell-with-one-line-the-file-lacks": ([_code("a = 1", "b = 2")], "a = 1\n", [0]),
    "lines-are-compared-stripped": ([_code("  a = 1  ")], "a = 1\n", []),
    "a-cell-of-blank-lines": ([_code("", "  ")], "", []),
    "two-cells-that-write-one-line-need-it-twice": (
        [_code("x = 1"), _code("x = 1")],
        "x = 1\n",
        [1],
    ),
    "two-copies-cover-two-cells": (
        [_code("x = 1"), _code("x = 1")],
        "x = 1\nx = 1\n",
        [],
    ),
    # The exporter rewrites every line of this code cell, so none is looked for.
    "a-code-cell-of-only-rewritten-lines": (
        [_code("%matplotlib inline", "!ls")],
        "",
        [],
    ),
}


@pytest.mark.parametrize("case", list(MISSING), ids=list(MISSING))
def test_a_cell_is_missing_when_its_source_is_not_in_the_converted_file(case):
    cells, converted, missing = MISSING[case]

    assert _missing(converted, cells) == missing


def test_a_cell_of_a_type_for_text_is_not_looked_for():
    cells = [
        {"cell_type": "markdown", "source": "# Title\n"},
        {"cell_type": "raw", "source": "raw text\n"},
        _code("a = 1"),
    ]

    assert _missing("a = 1\n", cells) == []


def test_a_heading_cell_is_a_cell_for_text_only_in_format_3():
    cells = [{"cell_type": "heading", "source": "a title\n"}]

    assert _missing("", cells, upgraded=True) == []
    assert _missing("", cells) == [0]


def test_a_cell_of_a_type_the_format_does_not_define_is_looked_for():
    cells = [{"cell_type": CANARY, "source": "z = 1\n"}, {"source": "y = 1\n"}]

    assert _missing("", cells) == [0, 1]
    assert _missing("z = 1\ny = 1\n", cells) == []


def test_a_source_that_is_not_text_is_never_in_the_file():
    cells = [
        {"cell_type": "code", "source": 5},
        {"cell_type": "code", "source": ["a = 1\n", 2]},
        "not a cell",
    ]

    assert _missing("a = 1\n2\n5\nnot a cell\n", cells) == [0, 1, 2]


def test_a_line_the_exporter_rewrites_is_not_looked_for_but_the_rest_of_the_cell_is():
    cells = [_code("%matplotlib inline", "a = 1", "!ls")]
    rewritten = (
        "get_ipython().run_line_magic('matplotlib', 'inline')\n"
        "a = 1\n"
        "get_ipython().system('ls')\n"
    )

    assert _missing(rewritten, cells) == []
    assert _missing("get_ipython().system('ls')\n", cells) == [0]


def test_a_cell_magic_cell_is_not_checked():
    cells = [_code("%%time", "a = 1")]

    assert _missing("get_ipython().run_cell_magic('time', '', 'a = 1')\n", cells) == []


def test_the_exemptions_for_rewritten_lines_are_for_code_cells_only():
    # nbconvert writes no cell whose type the format does not define, or that has
    # none, so it rewrote nothing in one: its lines are looked for as written, the
    # cell magic and the magic and shell lines included.
    cells = [
        {"cell_type": CANARY, "source": "%%capture\nkey = 1\n"},
        {"source": "%matplotlib inline\n!ls\n"},
    ]
    rewritten = (
        "get_ipython().run_cell_magic('capture', '', 'key = 1')\n"
        "get_ipython().run_line_magic('matplotlib', 'inline')\n"
        "get_ipython().system('ls')\n"
    )

    assert _missing(rewritten, cells) == [0, 1]
    assert _missing("%%capture\nkey = 1\n%matplotlib inline\n!ls\n", cells) == []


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
