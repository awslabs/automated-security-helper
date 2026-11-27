"""How the converted-sources record and the span-map sidecar keep their siblings.

A converter writes a record of what it converted and, per generated file, a
sidecar of line spans. One bad entry costs only itself. A record that cannot be
read, or is not a JSON object, costs only its converter's entries and is named in
a warning. A record that is a link is skipped without a line: the suite pins the
skip, not the silence. Every other converter's entries and every other row are
read exactly as written. A repeated key in the record is not pinned: the read is
last-wins, and pinning that would cement it.
"""

from types import SimpleNamespace

import pytest

from automated_security_helper.utils.scan_output_dirs import (
    CONVERTED_SOURCES_FILE_NAME,
    MAX_SPAN_MAP_BYTES,
    _read_span_rows,
    converted_sources_of,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    oversized_text,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit

ARCHIVE = {"archive/a__zip/": "a.zip"}
JUPYTER = {
    "jupyter/x.py": "x.ipynb",
    "jupyter/y.py": "y.ipynb",
    "jupyter/z.py": "z.ipynb",
}
PYTHON = {"python/p.py": "p.src"}
SIBLINGS = {**ARCHIVE, **PYTHON}
EVERY_ENTRY = {**ARCHIVE, **JUPYTER, **PYTHON}


def _tree(tmp_path, jupyter_content=None):
    work = tmp_path / "out" / "converted"
    for name, document in (
        ("archive", ARCHIVE),
        ("jupyter", JUPYTER),
        ("python", PYTHON),
    ):
        directory = work / name
        directory.mkdir(parents=True)
        path = directory / CONVERTED_SOURCES_FILE_NAME
        if name == "jupyter" and jupyter_content is not None:
            if isinstance(jupyter_content, bytes):
                write_bytes(path, jupyter_content)
            else:
                write_text(path, jupyter_content)
        else:
            write_text(path, json_text(document))
    return SimpleNamespace(work_dir=work)


def test_the_control_reads_every_entry(tmp_path, capture):
    assert converted_sources_of(_tree(tmp_path)) == EVERY_ENTRY
    assert_no_ash_warning(capture)


def test_an_entry_whose_value_is_not_text_is_left_out_and_its_siblings_kept(tmp_path):
    document = dict(JUPYTER, **{"jupyter/y.py": 7})
    context = _tree(tmp_path, json_text(document))
    expected = {k: v for k, v in EVERY_ENTRY.items() if k != "jupyter/y.py"}
    assert converted_sources_of(context) == expected


def test_an_entry_with_an_empty_key_is_left_out_and_its_siblings_kept(tmp_path):
    document = dict(JUPYTER, **{"": "w.ipynb"})
    assert converted_sources_of(_tree(tmp_path, json_text(document))) == EVERY_ENTRY


def test_a_file_that_is_a_link_is_skipped_and_the_other_converters_are_read(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    write_text(outside / "record.json", json_text({"jupyter/q.py": "q.ipynb"}))
    context = _tree(tmp_path)
    link = context.work_dir / "jupyter" / CONVERTED_SOURCES_FILE_NAME
    link.unlink()
    link.symlink_to(outside / "record.json")
    assert converted_sources_of(context) == SIBLINGS


def test_a_very_long_value_is_kept_as_written(tmp_path):
    long_value = oversized_text(1024 * 1024)
    document = dict(JUPYTER, **{"jupyter/y.py": long_value})
    found = converted_sources_of(_tree(tmp_path, json_text(document)))
    assert found["jupyter/y.py"] == long_value


def test_a_lone_surrogate_in_a_value_is_kept_as_written(tmp_path):
    text = json_text_with_lone_surrogate_at(JUPYTER, "/jupyter~1y.py")
    found = converted_sources_of(_tree(tmp_path, text))
    assert found["jupyter/y.py"] == "y.ipynb" + LONE_SURROGATE


def test_a_file_that_is_not_utf8_is_skipped_named_and_the_others_read(
    tmp_path, capture
):
    text = json_text(JUPYTER)
    at = text.index("y.ipynb") + 1
    damaged = text[:at].encode("utf-8") + UNDECODABLE_UTF8 + text[at:].encode("utf-8")
    assert converted_sources_of(_tree(tmp_path, damaged)) == SIBLINGS
    assert_ash_warning_naming(
        capture, "jupyter/converted-sources.json", "could not be read"
    )


def test_a_file_cut_short_is_skipped_named_and_the_others_read(tmp_path, capture):
    damaged = cut_inside(json_text(JUPYTER), "y.ipynb")
    assert converted_sources_of(_tree(tmp_path, damaged)) == SIBLINGS
    assert_ash_warning_naming(
        capture, "jupyter/converted-sources.json", "could not be read"
    )


def test_a_record_that_is_not_an_object_costs_its_converter_only(tmp_path, capture):
    assert converted_sources_of(_tree(tmp_path, "[1, 2]")) == SIBLINGS
    assert_ash_warning_naming(
        capture, "jupyter/converted-sources.json", "not a JSON object"
    )


# The span-map sidecar.


def _row(number, **changes):
    row = {
        "script_line": number,
        "line": number,
        "col": 1,
        "end_line": number,
        "end_col": 5,
        "source_file": "nb.ipynb",
    }
    row.update(changes)
    return row


@pytest.fixture
def span_tree(tmp_path):
    source = (tmp_path / "src").resolve()
    source.mkdir()
    write_text(source / "nb.ipynb", "{}")
    sidecar = tmp_path / "w" / "nb__ipynb-converted.py.spanmap.json"
    sidecar.parent.mkdir()
    return source, sidecar


def _rows(span_tree, rows):
    source, sidecar = span_tree
    write_text(sidecar, json_text(rows))
    return _read_span_rows(sidecar, source, "nb.ipynb")


def test_the_control_reads_every_row(span_tree):
    assert _rows(span_tree, [_row(1), _row(2), _row(3)]) == {
        1: _row(1),
        2: _row(2),
        3: _row(3),
    }


def test_a_row_naming_another_file_than_the_recorded_one_is_left_out_with_siblings_kept(
    span_tree,
):
    # The other file is real and inside the tree, so only the comparison with the
    # recorded source can leave its row out.
    source, _ = span_tree
    write_text(source / "other.ipynb", "{}")
    found = _rows(span_tree, [_row(1), _row(2, source_file="other.ipynb"), _row(3)])
    assert found == {1: _row(1), 3: _row(3)}


def test_a_recorded_source_that_climbs_out_of_the_tree_maps_nothing(
    span_tree, tmp_path
):
    source, sidecar = span_tree
    # The file the name reaches exists, so the climb is the only fault left.
    write_text(tmp_path / "nb.ipynb", "{}")
    rows = [_row(number, source_file="../nb.ipynb") for number in (1, 2, 3)]
    write_text(sidecar, json_text(rows))
    assert _read_span_rows(sidecar, source, "../nb.ipynb") == {}


def test_a_recorded_source_that_is_a_link_to_a_file_outside_maps_nothing(
    span_tree, tmp_path
):
    source, sidecar = span_tree
    outside = tmp_path / "outside"
    outside.mkdir()
    write_text(outside / "nb.ipynb", "{}")
    (source / "nb.ipynb").unlink()
    try:
        (source / "nb.ipynb").symlink_to(outside / "nb.ipynb")
    except OSError:
        pytest.fail("this platform cannot make the link the case needs")
    write_text(sidecar, json_text([_row(number) for number in (1, 2, 3)]))
    assert _read_span_rows(sidecar, source, "nb.ipynb") == {}


def test_a_row_whose_number_is_a_bool_is_left_out_and_its_siblings_kept(span_tree):
    found = _rows(span_tree, [_row(1), _row(2, line=True), _row(3)])
    assert found == {1: _row(1), 3: _row(3)}


def test_a_sidecar_over_the_size_limit_names_nothing(span_tree):
    source, sidecar = span_tree
    # JSON allows white space after the document, so these two sidecars hold the
    # same rows and differ only in size: the one at the limit is read, and one
    # byte more is refused for its size alone.
    document = json_text([_row(1)])
    at_the_limit = document + " " * (MAX_SPAN_MAP_BYTES - len(document))
    write_text(sidecar, at_the_limit)
    assert len(at_the_limit) == MAX_SPAN_MAP_BYTES
    assert _read_span_rows(sidecar, source, "nb.ipynb") == {1: _row(1)}
    write_text(sidecar, at_the_limit + " ")
    assert _read_span_rows(sidecar, source, "nb.ipynb") == {}


def test_a_sidecar_that_is_a_link_names_nothing(span_tree, tmp_path):
    source, sidecar = span_tree
    elsewhere = tmp_path / "elsewhere.json"
    write_text(elsewhere, json_text([_row(1)]))
    sidecar.symlink_to(elsewhere)
    assert _read_span_rows(sidecar, source, "nb.ipynb") == {}
