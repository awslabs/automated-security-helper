"""nbconvert says a notebook does not validate and still exits 0.

nbconvert converts what it can read of such a notebook and leaves out the rest.
The converted file is kept, as before, but the cells it could not read are
named, so a converted file that lacks code does not look complete. The child is
a double: nothing here starts nbconvert.
"""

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


# (id, injection, cells nbconvert reports, cells it leaves out, converted text)
CASES = {
    "wrong-type": (
        lambda: with_value_at(MIDDLE_NB, "/cells/1/source", 5),
        (1,),
        (1,),
        "middle_a = 1\nmiddle_c = 3\n",
    ),
    "missing-field": (
        lambda: without_member(MIDDLE_NB, "/cells/1/cell_type"),
        (1,),
        (1,),
        "middle_a = 1\nmiddle_c = 3\n",
    ),
    "bad-enum": (
        lambda: with_value_at(MIDDLE_NB, "/cells/1/cell_type", CANARY),
        (1,),
        (1,),
        "middle_a = 1\nmiddle_c = 3\n",
    ),
    "out-of-range": (
        lambda: with_value_at(MIDDLE_NB, "/cells/1/execution_count", -1),
        (1,),
        (),
        code_text(MIDDLE_NB),
    ),
    "unknown-field": (
        lambda: {
            **MIDDLE_NB,
            "cells": [
                MIDDLE_NB["cells"][0],
                {**MIDDLE_NB["cells"][1], "dl_extra": True},
                MIDDLE_NB["cells"][2],
            ],
        },
        (1,),
        (),
        code_text(MIDDLE_NB),
    ),
}


@pytest.mark.parametrize("case", list(CASES), ids=list(CASES))
def test_a_notebook_nbconvert_reports_invalid_is_kept_and_the_cell_is_named(
    case, tmp_path, monkeypatch, capture
):
    build, reported, dropped, converted_text = CASES[case]
    runner = nbconvert_double(reported=reported, dropped=dropped)
    context, converter = _run(tmp_path, monkeypatch, json_text(build()), runner)

    converted = _siblings(context)
    assert converted[MIDDLE] == converted_text
    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "/cells/1")
    assert_not_echoed(ash_messages(capture))


def test_a_report_that_names_no_cell_is_still_said(tmp_path, monkeypatch, capture):
    runner = nbconvert_double(bare_report=True)
    context, converter = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB), runner)

    _siblings(context)
    assert converter.failed_inputs == []
    assert_ash_warning_naming(capture, MIDDLE, "did not name")
    assert_not_echoed(ash_messages(capture))


def test_the_uv_route_names_the_cell_too(tmp_path, monkeypatch, capture):
    runner = nbconvert_double(reported=(1,), dropped=(1,))
    middle = json_text(with_value_at(MIDDLE_NB, "/cells/1/cell_type", CANARY))
    context, converter = _run(tmp_path, monkeypatch, middle, runner, route=uv_route)

    converted = _siblings(context)
    assert converted[MIDDLE] == "middle_a = 1\nmiddle_c = 3\n"
    assert_ash_warning_naming(capture, MIDDLE, "/cells/1")
    assert_not_echoed(ash_messages(capture))


def test_a_cell_nbconvert_cannot_write_is_a_failed_input_naming_the_notebook(
    tmp_path, monkeypatch, capture
):
    runner = nbconvert_double(exit_code=1)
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
