"""Real nbconvert on a notebook with one cell that does not validate.

The unit rows for such a notebook use a double for nbconvert, so what the
converter does for a cell nbformat reports invalid rests on the double's reading
of nbconvert: whether it exits 0, whether its stderr holds nbformat's report, and
whether the report carries a location line for the cell. This module runs the
real nbconvert, with no double, and records for each case what it did, as junit
properties: the exit code of each launch, whether its stderr held the report
"Notebook JSON is invalid", whether it held a location line for the second cell
of the middle notebook, and whether that cell's code is in the converted file. The
properties are the measurement; nothing here asserts which way nbconvert answers.

What is asserted holds whichever way it answers. The notebooks beside the bad one
convert with their code, and the second cell of the bad one is accounted for by the
converted file. When its code is in the file nothing was lost: there is no failed
input, and a warning names the cell when nbformat's report did. When its code is not
in the file, the notebook is a failed input (of kind input when nbconvert exited 0
and wrote the file). A notebook converted without the cell that says nothing about
it fails here.

Each launch is read through a wrapper that calls the real launch function and
returns what it returned, on the route the converter takes (the direct launch of
the nbconvert it found, or the uv tool runner). The route is the one the
converter's dependency check chooses for these notebooks, recorded as
`route_chosen`; the check runs after the notebooks are written and named as the
scan set, because with no notebook to convert it chooses none. This module is under
``tests/integration``, so it runs with ``--run-integration``. A host where
nbconvert cannot be provided fails here rather than skipping.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

import pytest

from automated_security_helper.plugin_modules.ash_builtin.converters import (
    jupyter_converter,
)
from automated_security_helper.plugin_modules.ash_builtin.converters.jupyter_converter import (
    JupyterConverter,
    JupyterConverterConfig,
)
from automated_security_helper.utils.scan_output_dirs import converted_sources_of
from automated_security_helper.utils.uv_tool_runner import UVToolRunner

pytestmark = pytest.mark.integration

FIRST = "analysis/first.ipynb"
MIDDLE = "analysis/middle.ipynb"
LAST = "analysis/last.ipynb"

FIRST_CODE = ["first_a = 1\n", "first_b = 2\n", "first_c = 3\n"]
MIDDLE_CODE = ["middle_a = 1\n", "middle_b = 2\n", "middle_c = 3\n"]
LAST_CODE = ["last_a = 1\n", "last_b = 2\n", "last_c = 3\n"]

# nbformat's report names where the error is on a line of its own.
CELL_1_LOCATION = re.compile(r"^On instance\['cells'\]\[1\]", re.MULTILINE)
INVALID = "Notebook JSON is invalid"


def _cell(prefix: str, index: int, code: str) -> dict:
    return {
        "cell_type": "code",
        "execution_count": None,
        "id": f"{prefix}-{index}",
        "metadata": {},
        "outputs": [],
        "source": [code],
    }


def _notebook(prefix: str, codes: list[str], bad=None) -> str:
    """A notebook that validates as nbformat 4.5, its second cell made by *bad*
    when that is given."""
    cells = [_cell(prefix, index, code) for index, code in enumerate(codes)]
    if bad is not None:
        cells[1] = bad(cells[1])
    return json.dumps(
        {
            "cells": cells,
            "metadata": {
                "kernelspec": {
                    "display_name": "Python 3",
                    "language": "python",
                    "name": "python3",
                },
                "language_info": {"name": "python"},
            },
            "nbformat": 4,
            "nbformat_minor": 5,
        },
        indent=1,
    )


# (id, how the second cell of the middle notebook is made wrong). Whether its code
# ends up in the converted file is what the case measures, not what it assumes; an
# extra key is the control, the likeliest cell to be rendered whole.
CASES = {
    "wrong-type": lambda cell: {**cell, "source": 5},
    "missing-field": lambda cell: {
        key: value for key, value in cell.items() if key != "cell_type"
    },
    "bad-enum": lambda cell: {**cell, "cell_type": "not-a-cell-type"},
    "unknown-field": lambda cell: {**cell, "dl_extra": True},
}


@pytest.fixture
def make_converter(test_plugin_context):
    """Build the converter and ask whether nbconvert can run, as a scan does.

    The check chooses the route nbconvert runs by (uv, or a jupyter-nbconvert it
    verified on PATH) only when the tree holds a notebook to convert. With none it
    answers True at once and chooses nothing, and the conversion then goes through
    uv, which a host with no package index cannot use. So the test calls this after
    it has written its notebooks and named them as the scan set, never before.
    """

    def build():
        built = JupyterConverter(
            context=test_plugin_context, config=JupyterConverterConfig()
        )
        if not built.validate_plugin_dependencies():
            pytest.fail(
                "nbconvert could not be provided, so the converter cannot be tested "
                "against it; this test needs a nbconvert on the host or the network"
            )
        return built

    return build


@pytest.fixture
def ash_warnings():
    """The message of every record the ash logger gives at WARNING or higher."""
    messages: list[str] = []

    class _Collector(logging.Handler):
        def emit(self, record):
            messages.append(record.getMessage())

    handler = _Collector(level=logging.WARNING)
    logger = logging.getLogger("ash")
    previous = logger.level
    logger.addHandler(handler)
    if logger.getEffectiveLevel() > logging.WARNING:
        logger.setLevel(logging.WARNING)
    try:
        yield messages
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous)


@pytest.fixture
def launches(monkeypatch):
    """Every nbconvert launch, as (route, exit code, stderr), in the order made.

    The real launch functions run and return what they returned; each wrapper
    only notes the answer. The direct route launches through the name the
    converter module imported, the uv route through the tool runner's method.
    """
    seen: list[tuple[str, object, str]] = []

    real_direct = jupyter_converter.run_ended_with_the_server

    def through_direct(*args, **kwargs):
        result = real_direct(*args, **kwargs)
        seen.append(
            (
                "direct",
                getattr(result, "returncode", None),
                getattr(result, "stderr", None) or "",
            )
        )
        return result

    real_run_tool = UVToolRunner.run_tool

    def through_uv(self, *args, **kwargs):
        result = real_run_tool(self, *args, **kwargs)
        seen.append(
            (
                "uv",
                getattr(result, "returncode", None),
                getattr(result, "stderr", None) or "",
            )
        )
        return result

    monkeypatch.setattr(jupyter_converter, "run_ended_with_the_server", through_direct)
    monkeypatch.setattr(UVToolRunner, "run_tool", through_uv)
    return seen


def _converted_text(context) -> dict[str, str]:
    """``{notebook path in the tree: text of its converted file}``."""
    return {
        source: (Path(context.work_dir) / converted).read_text(encoding="utf-8")
        for converted, source in converted_sources_of(context).items()
    }


@pytest.mark.parametrize("case", list(CASES), ids=list(CASES))
def test_a_cell_nbformat_reports_invalid_is_accounted_for(
    case,
    make_converter,
    test_plugin_context,
    monkeypatch,
    launches,
    ash_warnings,
    record_property,
):
    bad = CASES[case]
    source = Path(test_plugin_context.source_dir)
    paths = {}
    for name, text in {
        FIRST: _notebook("first", FIRST_CODE),
        MIDDLE: _notebook("middle", MIDDLE_CODE, bad),
        LAST: _notebook("last", LAST_CODE),
    }.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        paths[name] = path
    monkeypatch.setattr(
        f"{jupyter_converter.__name__}.scan_set",
        lambda **kwargs: [str(path) for path in paths.values()],
    )
    # The dependency check runs now that the notebooks exist and the scan set names
    # them, so it chooses the route a scan of this tree would take.
    converter = make_converter()
    record_property("route_chosen", str(converter._nbconvert_route))
    # What the check launched itself (a version probe, say) is not a conversion.
    record_property("check_launches", str(len(launches)))
    launches.clear()

    converter.convert()

    converted = _converted_text(test_plugin_context)
    failed = [item for item in converter.failed_inputs if item.path == MIDDLE]
    named = any(MIDDLE in message and "/cells/1" in message for message in ash_warnings)
    reported = any(INVALID in stderr for _, _, stderr in launches)
    located = any(CELL_1_LOCATION.search(stderr) for _, _, stderr in launches)
    in_the_file = MIDDLE in converted and MIDDLE_CODE[1].strip() in converted[MIDDLE]
    if failed:
        outcome = f"failed input of kind {failed[0].kind}"
    elif MIDDLE not in converted:
        outcome = "not converted and not recorded"
    elif not in_the_file:
        outcome = "converted without the cell and not recorded"
    elif named:
        outcome = "converted with a warning naming the cell"
    else:
        outcome = "converted and nothing named the cell"
    # The measurement, recorded before anything is asserted so a failure keeps it.
    record_property("launches", str(len(launches)))
    record_property("routes", ",".join(route for route, _, _ in launches))
    record_property("exit_codes", ",".join(str(code) for _, code, _ in launches))
    record_property(
        "stderr_holds_the_report",
        ",".join(str(INVALID in stderr) for _, _, stderr in launches),
    )
    record_property(
        "stderr_holds_a_location_for_cell_1",
        ",".join(
            str(bool(CELL_1_LOCATION.search(stderr))) for _, _, stderr in launches
        ),
    )
    record_property("cell_1_is_in_the_converted_file", str(in_the_file))
    record_property("outcome", outcome)

    # The notebooks beside the bad one convert with their code.
    for name, codes in ((FIRST, FIRST_CODE), (LAST, LAST_CODE)):
        assert name in converted, (name, sorted(converted), outcome)
        for code in codes:
            assert code.strip() in converted[name], (name, code)

    # The bad notebook is accounted for by the converted file, whichever way
    # nbconvert answered.
    if in_the_file:
        # The code of the cell is there: nothing was lost, so the report is a warning
        # and no failed input is recorded, whatever the cell's shape.
        assert not failed, outcome
        if located:
            assert named, outcome
        elif reported:
            assert any(MIDDLE in message for message in ash_warnings), outcome
    else:
        # The cell's code is not there: the notebook is recorded, once. One that
        # nbconvert converted is recorded as converted only in part.
        assert len(failed) == 1, outcome
        if MIDDLE in converted:
            assert failed[0].kind == "input", outcome
