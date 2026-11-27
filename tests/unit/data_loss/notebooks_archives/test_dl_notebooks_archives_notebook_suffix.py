"""A notebook whose suffix is written in another case is still a notebook.

The archive converter reads a member's suffix in lower case so that case does
not hide a scannable file; the notebook converter must agree, or a file named
with a capital suffix is never converted and nothing says so.
"""

import pytest

from tests.unit.data_loss.dl_kit.dl_mutations import json_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_mapping_survives,
    assert_no_ash_warning,
)
from tests.unit.data_loss.notebooks_archives.dl_converter_world import (
    JUPYTER,
    code_text,
    converted_by_source,
    direct_route,
    jupyter_converter,
    like_nbconvert,
    notebook,
    plugin_context,
    use_scan_set,
    write_files,
)

pytestmark = [pytest.mark.unit, pytest.mark.usefixtures("no_tool_probes")]

FIRST_NB = notebook("first", ["first_a = 1\n", "first_b = 2\n"])
MIDDLE_NB = notebook("middle", ["middle_a = 1\n", "middle_b = 2\n"])
LAST_NB = notebook("last", ["last_a = 1\n", "last_b = 2\n"])


def _convert(tmp_path, monkeypatch, middle_name):
    context = plugin_context(tmp_path, monkeypatch)
    paths = write_files(
        context,
        {
            "analysis/first.ipynb": json_text(FIRST_NB),
            f"analysis/{middle_name}": json_text(MIDDLE_NB),
            "analysis/last.ipynb": json_text(LAST_NB),
            "analysis/notes.ipynb.txt": "not a notebook\n",
        },
    )
    use_scan_set(monkeypatch, JUPYTER, paths)
    converter = jupyter_converter(context)
    runner = like_nbconvert()
    started = direct_route(monkeypatch, converter, runner)
    converter.convert()
    assert started == []
    assert runner.routes and set(runner.routes) == {"direct"}, runner.routes
    return context, converter


def test_control_a_lower_case_suffix_is_converted_and_a_text_file_is_not(
    tmp_path, monkeypatch, capture
):
    context, converter = _convert(tmp_path, monkeypatch, "middle.ipynb")

    assert converted_by_source(context) == {
        "analysis/first.ipynb": code_text(FIRST_NB),
        "analysis/middle.ipynb": code_text(MIDDLE_NB),
        "analysis/last.ipynb": code_text(LAST_NB),
    }
    assert converter.candidate_input_count() == 3
    assert converter.failed_inputs == []
    assert converter.refused_inputs == []
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "suffix", [".IPYNB", ".Ipynb", ".ipyNB"], ids=["upper", "title", "mixed"]
)
def test_a_suffix_in_another_case_is_converted_with_its_neighbors(
    suffix, tmp_path, monkeypatch, capture
):
    name = f"Middle{suffix}"
    context, converter = _convert(tmp_path, monkeypatch, name)

    expected = {
        "analysis/first.ipynb": code_text(FIRST_NB),
        f"analysis/{name}": code_text(MIDDLE_NB),
        "analysis/last.ipynb": code_text(LAST_NB),
    }
    assert_mapping_survives(expected, converted_by_source(context), bad_key=None)
    assert converter.candidate_input_count() == 3
    assert converter.failed_inputs == []
    assert converter.refused_inputs == []
    assert_no_ash_warning(capture)


def test_a_file_named_with_the_suffix_alone_is_still_selected(
    tmp_path, monkeypatch, capture
):
    context = plugin_context(tmp_path, monkeypatch)
    paths = write_files(context, {"analysis/.ipynb": json_text(MIDDLE_NB)})
    use_scan_set(monkeypatch, JUPYTER, paths)
    converter = jupyter_converter(context)

    assert converter._notebooks_in_scan_set() == [str(paths[0])]
