"""A damaged transcripts.json costs only itself; a repeated key is refused, not read.

The middle file of three is made wrong in one way at a time. Every class either
refuses that file by name (and the other two are read exactly as written) or keeps
it as written. A key written twice is the class that was read last-wins, silently.
"""

from pathlib import Path

import pytest

from automated_security_helper.base.tool_transcript import parse_transcript_file
from automated_security_helper.core.plugin_conformance import (
    discover_transcript_files,
    discover_transcripts,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_text,
    with_member,
    with_value_at,
    without_member,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_no_ash_warning,
    assert_refusal,
)
from tests.unit.data_loss.transcripts.dl_transcripts_kit import (
    donor_transcript,
    transcript,
    transcript_file,
)

pytestmark = pytest.mark.unit

B_DOC = transcript_file(
    transcript("fixture-lint-b1"),
    transcript("fixture-lint-b2"),
    transcript("fixture-lint-b3"),
)
DOCS = {
    "a": transcript_file(transcript("fixture-lint-a")),
    "b": B_DOC,
    "c": transcript_file(transcript("fixture-lint-c")),
}


def _build(root: Path, b_content) -> Path:
    scanners = root / "scanners"
    for name, document in DOCS.items():
        directory = scanners / name
        directory.mkdir(parents=True)
        path = directory / "transcripts.json"
        if name == "b" and b_content is not None:
            if isinstance(b_content, bytes):
                write_bytes(path, b_content)
            else:
                write_text(path, b_content)
        else:
            write_text(path, json_text(document))
    return scanners


def _assert_neighbors_read(discovery, scanners: Path) -> None:
    names = [path.name for path, _file in discovery.files if path.name != "b"]
    assert names == ["a", "c"], names
    for path, file in discovery.files:
        if path.name in ("a", "c"):
            assert path.parent == scanners
            assert (
                file.model_dump() == parse_transcript_file(DOCS[path.name]).model_dump()
            )


def _b_read(discovery):
    return [file for path, file in discovery.files if path.name == "b"]


def test_the_control_reads_every_file(tmp_path, capture):
    scanners = _build(tmp_path, None)
    discovery = discover_transcripts(scanners)
    assert [path.name for path, _file in discovery.files] == ["a", "b", "c"]
    assert discovery.unreadable == ()
    assert_no_ash_warning(capture)


def _refused_with(*needles):
    def check(discovery, scanners):
        _assert_neighbors_read(discovery, scanners)
        assert _b_read(discovery) == []
        assert len(discovery.unreadable) == 1
        problem = discovery.unreadable[0].problem
        for needle in ("b/transcripts.json", *needles):
            assert needle in problem, problem

    return check


def _kept_note_of_length(length):
    def check(discovery, scanners):
        _assert_neighbors_read(discovery, scanners)
        assert discovery.unreadable == ()
        (file,) = _b_read(discovery)
        assert len(file.transcripts[1].note) == length

    return check


def _kept_with_surrogate(discovery, scanners):
    _assert_neighbors_read(discovery, scanners)
    assert discovery.unreadable == ()
    (file,) = _b_read(discovery)
    assert file.transcripts[1].note.endswith(LONE_SURROGATE)


def _undecodable_b() -> bytes:
    text = json_text(B_DOC)
    marker = "fixture-lint-b2"
    at = text.index(marker) + len(marker)
    return text[:at].encode("utf-8") + UNDECODABLE_UTF8 + text[at:].encode("utf-8")


def _repeated_transcripts_b() -> str:
    return json_text_with_repeated_member(
        B_DOC, "/transcripts", [transcript("fixture-lint-b4")]
    )


def _repeated_in_one_transcript_b() -> str:
    return json_text_with_repeated_member(
        B_DOC,
        "/transcripts/1/results",
        [
            {
                "format": "sarif",
                "path": "captured/other.sarif",
                "sha256": donor_transcript()["results"][0]["sha256"],
            }
        ],
    )


_NOTE_LENGTH = 1024 * 1024 + 1

CASES = [
    pytest.param(
        json_text(with_value_at(B_DOC, "/transcripts/1/exit_code", "x")),
        _refused_with("transcripts.1.exit_code"),
        id="wrong-type",
    ),
    pytest.param(
        json_text(without_member(B_DOC, "/transcripts/1/results")),
        _refused_with("transcripts.1.results"),
        id="missing-field",
    ),
    pytest.param(
        json_text(with_value_at(B_DOC, "/transcripts/1/results", [])),
        _refused_with("at least one results file"),
        id="empty-field",
    ),
    pytest.param(
        json_text(with_value_at(B_DOC, "/transcripts/1/results/0/format", "xml")),
        _refused_with("transcripts.1.results.0.format"),
        id="bad-enum",
    ),
    pytest.param(
        json_text(with_value_at(B_DOC, "/schema_version", 2)),
        _refused_with("upgrade ASH to read it"),
        id="out-of-range",
    ),
    pytest.param(
        json_text(
            with_value_at(B_DOC, "/transcripts/1/results/0/path", "../escape.sarif")
        ),
        _refused_with("transcripts.1.results.0.path"),
        id="bad-path",
    ),
    pytest.param(
        json_text(
            with_value_at(B_DOC, "/transcripts/1/note", oversized_text(1024 * 1024))
        ),
        _kept_note_of_length(_NOTE_LENGTH),
        id="oversized",
    ),
    pytest.param(
        json_text_with_lone_surrogate_at(B_DOC, "/transcripts/1/note"),
        _kept_with_surrogate,
        id="lone-surrogate",
    ),
    pytest.param(
        _undecodable_b(),
        _refused_with("cannot be read as JSON"),
        id="undecodable-bytes",
    ),
    pytest.param(
        _repeated_transcripts_b(),
        _refused_with("'transcripts'", "more than once"),
        id="repeated-key",
    ),
    pytest.param(
        cut_inside(json_text(B_DOC), "fixture-lint-b2"),
        _refused_with("cannot be read as JSON"),
        id="truncated",
    ),
    pytest.param(
        json_text(with_member(B_DOC, "/transcripts/1", "recorder", "x")),
        _refused_with("transcripts.1.recorder"),
        id="unknown-field",
    ),
]


@pytest.mark.parametrize("b_content, check", CASES)
def test_one_damaged_file_costs_only_itself(tmp_path, b_content, check):
    scanners = _build(tmp_path, b_content)
    check(discover_transcripts(scanners), scanners)


def test_a_repeated_key_leaves_no_scanner_unconcerned(tmp_path):
    scanners = _build(tmp_path, _repeated_transcripts_b())
    discovery = discover_transcripts(scanners)
    assert len(discovery.unreadable) == 1
    assert discovery.unreadable[0].scanners is None
    assert discovery.unreadable[0].concerns("fixture-lint")


def test_a_key_written_twice_inside_one_transcript_refuses_its_file(tmp_path):
    scanners = _build(tmp_path, _repeated_in_one_transcript_b())
    discovery = discover_transcripts(scanners)
    _assert_neighbors_read(discovery, scanners)
    assert _b_read(discovery) == []
    assert len(discovery.unreadable) == 1
    problem = discovery.unreadable[0].problem
    for needle in ("b/transcripts.json", "'results'", "/transcripts/1"):
        assert needle in problem, problem


def test_an_unknown_top_level_key_refuses_its_file(tmp_path):
    scanners = _build(tmp_path, json_text(with_member(B_DOC, "", "generator", "x")))
    discovery = discover_transcripts(scanners)
    _assert_neighbors_read(discovery, scanners)
    assert len(discovery.unreadable) == 1
    assert "b/transcripts.json" in discovery.unreadable[0].problem
    assert "generator" in discovery.unreadable[0].problem


def test_the_strict_reader_refuses_a_key_written_twice(tmp_path):
    scanners = _build(tmp_path, _repeated_transcripts_b())
    with pytest.raises(ValueError) as excinfo:
        discover_transcript_files(scanners)
    assert_refusal(excinfo, ValueError, "'transcripts'", "more than once")
