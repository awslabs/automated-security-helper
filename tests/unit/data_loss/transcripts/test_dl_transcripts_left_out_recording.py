"""A current recording the harness cannot read is named when it is left out.

Three current recordings of one scanner; the middle one holds native bytes only
and names no adapter prep, so it cannot be read as findings. The two readable
siblings are judged exactly as if it were absent, and the row stays green; what
changes is that the left-out recording is said aloud.
"""

import pytest

from automated_security_helper.base.tool_transcript import ToolTranscript
from automated_security_helper.core.plugin_conformance import observe_transcripts
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)
from tests.unit.data_loss.transcripts.dl_transcripts_kit import (
    donor_transcript,
    fixture_transcripts_dir,
    transcript,
)

pytestmark = pytest.mark.unit


def _native_only(id_: str, **changes):
    digest = donor_transcript()["results"][0]["sha256"]
    return transcript(
        id_,
        results=[
            {
                "format": "json",
                "path": "captured/fixture-lint-1.0.0.sarif",
                "sha256": digest,
            }
        ],
        **changes,
    )


def _model(document):
    return ToolTranscript.model_validate(document)


def _observe(*documents):
    base = fixture_transcripts_dir()
    return observe_transcripts(
        "fixture-lint", [(base, _model(doc)) for doc in documents], "SAST"
    )


def test_the_control_reads_every_current_recording(capture):
    observed = _observe(
        transcript("fixture-lint-one"),
        transcript("fixture-lint-two"),
        transcript("fixture-lint-three"),
    )
    assert observed.problems == ()
    assert observed.current is not None
    assert_no_ash_warning(capture)


def test_a_current_recording_that_cannot_be_read_is_named_when_left_out(capture):
    siblings = _observe(
        transcript("fixture-lint-one"), transcript("fixture-lint-three")
    )
    observed = _observe(
        transcript("fixture-lint-one"),
        _native_only("fixture-lint-two"),
        transcript("fixture-lint-three"),
    )
    assert observed.current == siblings.current
    assert observed.every == siblings.every
    assert observed.problems == ()
    assert_ash_warning_naming(capture, "fixture-lint", "fixture-lint-two", "left out")


def test_a_recording_marked_not_observable_is_left_out_as_declared(capture):
    siblings = _observe(
        transcript("fixture-lint-one"), transcript("fixture-lint-three")
    )
    observed = _observe(
        transcript("fixture-lint-one"),
        _native_only("fixture-lint-two", observable=False, note="reduced by hand"),
        transcript("fixture-lint-three"),
    )
    assert observed.current == siblings.current
    assert observed.every == siblings.every
    assert observed.problems == ()
    # The recorder's own declaration: left out without a line.
    assert_no_ash_warning(capture)
