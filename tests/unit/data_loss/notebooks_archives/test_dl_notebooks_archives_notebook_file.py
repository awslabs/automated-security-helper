"""A notebook with one thing wrong must not cost the notebooks beside it.

Each case writes three notebooks, makes the middle one wrong in one way, and
checks that the first and the last are converted unchanged and that the middle
one is either converted or named in a report.
"""

import os

import pytest

from automated_security_helper.plugin_modules.ash_builtin.converters import (
    jupyter_converter,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_repeated_member,
    with_member,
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
    jupyter_converter as make_converter,
    like_nbconvert,
    notebook,
    plugin_context,
    use_scan_set,
    write_files,
)

pytestmark = [pytest.mark.unit, pytest.mark.usefixtures("no_tool_probes")]

FIRST = "analysis/first.ipynb"
MIDDLE = "analysis/middle.ipynb"
LAST = "analysis/last.ipynb"

FIRST_NB = notebook("first", ["first_a = 1\n", "first_b = 2\n", "first_c = 3\n"])
MIDDLE_NB = notebook("middle", ["middle_a = 1\n", "middle_b = 2\n", "middle_c = 3\n"])
LAST_NB = notebook("last", ["last_a = 1\n", "last_b = 2\n", "last_c = 3\n"])


def _run(tmp_path, monkeypatch, middle, runner=None):
    """Write the three notebooks (the middle one as given) and convert them."""
    context = plugin_context(tmp_path, monkeypatch)
    paths = write_files(
        context,
        {FIRST: json_text(FIRST_NB), MIDDLE: middle, LAST: json_text(LAST_NB)},
    )
    use_scan_set(monkeypatch, JUPYTER, paths)
    converter = make_converter(context)
    runner = runner or like_nbconvert()
    started = direct_route(monkeypatch, converter, runner)
    converter.convert()
    assert started == []
    assert runner.routes and set(runner.routes) == {"direct"}, runner.routes
    return context, converter, runner


def _siblings_converted(context, middle_present):
    converted = converted_by_source(context)
    expected = {
        FIRST: code_text(FIRST_NB),
        MIDDLE: code_text(MIDDLE_NB),
        LAST: code_text(LAST_NB),
    }
    assert_mapping_survives(
        expected, converted, bad_key=None if middle_present else MIDDLE
    )
    return converted


def test_control_every_notebook_is_converted(tmp_path, monkeypatch, capture):
    context, converter, runner = _run(tmp_path, monkeypatch, json_text(MIDDLE_NB))

    _siblings_converted(context, middle_present=True)
    assert converter.failed_inputs == []
    assert converter.refused_inputs == []
    assert converter.candidate_input_count() == 3
    assert_no_ash_warning(capture)
    for staged in runner.notebooks:
        assert "nbconvert_exporter" not in staged["metadata"]["language_info"]


def _refused_input(converter, reason_part):
    (failed,) = converter.failed_inputs
    assert failed.path == MIDDLE
    assert failed.kind == "input"
    assert reason_part in failed.reason
    return failed


def test_wrong_type_cells_is_refused_alone(tmp_path, monkeypatch, capture):
    text = json_text(with_value_at(MIDDLE_NB, "/cells", {}))
    context, converter, _ = _run(tmp_path, monkeypatch, text)

    _siblings_converted(context, middle_present=False)
    _refused_input(converter, "it has no cells list")
    assert_ash_warning_naming(capture, MIDDLE, "it has no cells list")


def test_missing_cells_is_refused_alone(tmp_path, monkeypatch, capture):
    text = json_text(without_member(MIDDLE_NB, "/cells"))
    context, converter, _ = _run(tmp_path, monkeypatch, text)

    _siblings_converted(context, middle_present=False)
    _refused_input(converter, "it has no cells list")
    assert_ash_warning_naming(capture, MIDDLE, "it has no cells list")


def test_oversized_is_refused_alone(tmp_path, monkeypatch, capture):
    monkeypatch.setattr(f"{JUPYTER}._NOTEBOOK_MAX_BYTES", 4096)
    bound = jupyter_converter._NOTEBOOK_MAX_BYTES
    text = json_text(MIDDLE_NB)
    text = text + " " * (bound + 1 - len(text.encode()))
    assert len(text.encode()) == bound + 1
    context, converter, _ = _run(tmp_path, monkeypatch, text)

    _siblings_converted(context, middle_present=False)
    _refused_input(converter, f"larger than {bound} bytes")
    assert_ash_warning_naming(capture, MIDDLE, f"larger than {bound} bytes")


def test_undecodable_bytes_are_refused_alone(tmp_path, monkeypatch, capture):
    raw = (
        json_text(MIDDLE_NB)
        .encode()
        .replace(b"middle_b", b"middle" + UNDECODABLE_UTF8 + b"b")
    )
    context, converter, _ = _run(tmp_path, monkeypatch, raw)

    _siblings_converted(context, middle_present=False)
    _refused_input(converter, "its text is not UTF-8")
    assert_ash_warning_naming(capture, MIDDLE, "its text is not UTF-8")


def test_truncated_is_refused_alone(tmp_path, monkeypatch, capture):
    text = cut_inside(json_text(MIDDLE_NB), "middle_b")
    context, converter, _ = _run(tmp_path, monkeypatch, text)

    _siblings_converted(context, middle_present=False)
    _refused_input(converter, "its text is not JSON")
    assert_ash_warning_naming(capture, MIDDLE, "its text is not JSON")


REPEAT_POSITIONS = {
    "top-level-cells": (
        MIDDLE_NB,
        "/cells",
        [
            {
                "cell_type": "code",
                "execution_count": None,
                "id": "other",
                "metadata": {},
                "outputs": [],
                "source": ["middle_other = " + CANARY + "\n"],
            }
        ],
        ("key 'cells'", "at the top level"),
    ),
    "cell-source": (
        MIDDLE_NB,
        "/cells/1/source",
        ["middle_hidden = " + CANARY + "\n"],
        ("key 'source'", "/cells/1"),
    ),
    "language-info": (
        MIDDLE_NB,
        "/metadata/language_info/name",
        "r",
        ("key 'name'", "/metadata/language_info"),
    ),
    "worksheets": (
        {
            "worksheets": [{"cells": [{"cell_type": "code", "input": ["x = 1"]}]}],
            "metadata": {},
            "nbformat": 3,
            "nbformat_minor": 0,
        },
        "/worksheets",
        [{"cells": [{"cell_type": "code", "input": ["y = " + CANARY]}]}],
        ("key 'worksheets'", "at the top level"),
    ),
}


@pytest.mark.parametrize("position", list(REPEAT_POSITIONS), ids=list(REPEAT_POSITIONS))
def test_a_key_written_twice_refuses_that_notebook_and_names_the_key(
    position, tmp_path, monkeypatch, capture
):
    document, pointer, second, needles = REPEAT_POSITIONS[position]
    text = json_text_with_repeated_member(document, pointer, second)
    context, converter, _ = _run(tmp_path, monkeypatch, text)

    _siblings_converted(context, middle_present=False)
    assert MIDDLE not in converted_by_source(context)
    failed = _refused_input(converter, "not a Jupyter notebook: ")
    for needle in needles:
        assert needle in failed.reason
    assert_ash_warning_naming(capture, MIDDLE, *needles)
    assert converter.candidate_input_count() == 2
    assert_not_echoed(
        ash_messages(capture) + [item.reason for item in converter.failed_inputs]
    )


# What the reason shows in place of a name the notebook format does not define.
WITHHELD = "withheld"

# A key written twice where a notebook's keys are its author's own: the name of the
# repeated key, or of an object above it, carries the CANARY. The reason names the
# place by the notebook format's own words and shows the rest as the placeholder.
HIDDEN_POSITIONS = {
    "cell-metadata-key": (
        with_member(MIDDLE_NB, "/cells/1/metadata", CANARY + "-key", "first"),
        "/cells/1/metadata/" + CANARY + "-key",
        "second",
        f"key '{WITHHELD}' appears more than once in the object at /cells/1/metadata",
    ),
    "cell-metadata-parent": (
        with_member(MIDDLE_NB, "/cells/1/metadata", CANARY + "-group", {"x": 1}),
        "/cells/1/metadata/" + CANARY + "-group/x",
        2,
        (
            f"key '{WITHHELD}' appears more than once in the object at "
            f"/cells/1/metadata/{WITHHELD}"
        ),
    ),
    "output-data-key": (
        with_value_at(
            MIDDLE_NB,
            "/cells/1/outputs",
            [
                {
                    "output_type": "display_data",
                    "data": {CANARY + "-mime": "a"},
                    "metadata": {},
                }
            ],
        ),
        "/cells/1/outputs/0/data/" + CANARY + "-mime",
        "b",
        (
            f"key '{WITHHELD}' appears more than once in the object at "
            "/cells/1/outputs/0/data"
        ),
    ),
}


@pytest.mark.parametrize("position", list(HIDDEN_POSITIONS), ids=list(HIDDEN_POSITIONS))
def test_a_repeated_key_the_notebook_format_does_not_define_is_not_shown(
    position, tmp_path, monkeypatch, capture
):
    document, pointer, second, where = HIDDEN_POSITIONS[position]
    text = json_text_with_repeated_member(document, pointer, second)
    assert CANARY in text
    context, converter, _ = _run(tmp_path, monkeypatch, text)

    _siblings_converted(context, middle_present=False)
    failed = _refused_input(converter, "not a Jupyter notebook: ")
    assert failed.reason == "not a Jupyter notebook: " + where
    assert_ash_warning_naming(capture, MIDDLE, where)
    assert_not_echoed(
        ash_messages(capture) + [item.reason for item in converter.failed_inputs]
    )


def test_a_long_path_is_cut_and_says_how_many_levels_it_leaves_out(
    tmp_path, monkeypatch, capture
):
    # The bound is read when the case runs, so a converter without one fails here.
    bound = jupyter_converter._MAX_POINTER_SEGMENTS
    assert bound >= 3
    document = MIDDLE_NB
    pointer = "/cells/1/metadata"
    for level in range(bound):
        document = with_member(document, pointer, f"{CANARY}-{level}", {})
        pointer += f"/{CANARY}-{level}"
    document = with_member(document, pointer, "x", 1)
    text = json_text_with_repeated_member(document, pointer + "/x", 2)
    context, converter, _ = _run(tmp_path, monkeypatch, text)

    _siblings_converted(context, middle_present=False)
    failed = _refused_input(converter, "not a Jupyter notebook: ")
    # The repeating object is 3 + bound segments down: the first bound are shown
    # (three of the format's own words, then the placeholder), and the 3 below
    # them are counted.
    shown = "/cells/1/metadata" + f"/{WITHHELD}" * (bound - 3)
    assert failed.reason == (
        "not a Jupyter notebook: key "
        f"'{WITHHELD}' appears more than once in the object 3 levels below {shown}"
    )
    assert_ash_warning_naming(capture, MIDDLE, "3 levels below")
    assert_not_echoed(
        ash_messages(capture) + [item.reason for item in converter.failed_inputs]
    )


def test_a_file_extension_that_is_not_plain_is_dropped_and_named(
    tmp_path, monkeypatch, capture
):
    r_notebook = notebook("middle", ["middle_a = 1\n", "middle_b = 2\n"], language="r")
    text = json_text(
        with_value_at(
            r_notebook,
            "/metadata/language_info/file_extension",
            "../" + CANARY + ".r",
        )
    )
    context = plugin_context(tmp_path, monkeypatch)
    paths = write_files(
        context,
        {FIRST: json_text(FIRST_NB), MIDDLE: text, LAST: json_text(LAST_NB)},
    )
    use_scan_set(monkeypatch, JUPYTER, paths)
    converter = make_converter(context)
    runner = like_nbconvert()
    started = direct_route(monkeypatch, converter, runner)

    converter.convert()

    assert started == []
    assert runner.routes and set(runner.routes) == {"direct"}, runner.routes
    converted = converted_by_source(context)
    assert converted[MIDDLE] == code_text(r_notebook)
    assert converted[FIRST] == code_text(FIRST_NB)
    assert converted[LAST] == code_text(LAST_NB)
    staged_middle = runner.notebooks[1]
    assert "file_extension" not in staged_middle["metadata"]["language_info"]
    assert_ash_warning_naming(capture, MIDDLE, "/metadata/language_info/file_extension")
    assert_not_echoed(ash_messages(capture))


@pytest.mark.skipif(os.name == "nt", reason="needs symbolic links")
def test_a_notebook_that_links_out_of_the_tree_is_refused_alone(
    tmp_path, monkeypatch, capture
):
    outside = tmp_path / "elsewhere" / "outside.ipynb"
    outside.parent.mkdir()
    outside.write_text(json_text(MIDDLE_NB), encoding="utf-8")
    context = plugin_context(tmp_path, monkeypatch)
    first, last = write_files(
        context, {FIRST: json_text(FIRST_NB), LAST: json_text(LAST_NB)}
    )
    link = first.parent / "middle.ipynb"
    link.symlink_to(outside)
    use_scan_set(monkeypatch, JUPYTER, [first, link, last])
    converter = make_converter(context)
    runner = like_nbconvert()
    started = direct_route(monkeypatch, converter, runner)

    converter.convert()

    assert started == []
    assert runner.routes and set(runner.routes) == {"direct"}, runner.routes
    assert [refused.path for refused in converter.refused_inputs] == [MIDDLE]
    assert_ash_warning_naming(capture, "Skipped converter input", "middle.ipynb")
    converted = converted_by_source(context)
    assert set(converted) == {FIRST, LAST}
    assert len(runner.notebooks) == 2


def test_the_exporter_class_never_reaches_nbconvert(tmp_path, monkeypatch):
    probe = "dl_probe_module.ProbeExporter" + CANARY
    nb = with_value_at(MIDDLE_NB, "/metadata/language_info/nbconvert_exporter", probe)
    context, _, runner = _run(tmp_path, monkeypatch, json_text(nb))

    # Every copy nbconvert was given, the middle notebook's included, has the key
    # removed. The loss this fails on is the converter handing nbconvert a copy
    # that still names the exporter class.
    assert len(runner.notebooks) == 3
    for staged in runner.notebooks:
        assert "nbconvert_exporter" not in staged["metadata"]["language_info"]
