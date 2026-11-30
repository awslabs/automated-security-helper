# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A reason read back from a results file is checked before anything uses it.

The scan phase writes a reason through ``FailureReason``, which refuses a sentence
that is not a short reason and a code that is not written as one. A results file
is text nobody here wrote: an ERROR row or per-target report that carries a path in
``error_reason``, or a malformed ``error_reason_code``, would otherwise be copied
onto the rebuilt row, into ``ash.flat.json`` and into the YAML report, where only
``get_scanners_not_run`` checked it again. The pair is checked where it is read
(``unified_metrics._reason_pair``) and again where the flat rows are built.
"""

from __future__ import annotations

import pytest

from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core import unified_metrics
from automated_security_helper.core.enums import ScannerStatus
from automated_security_helper.core.unified_metrics import (
    get_unified_scanner_metrics,
    populate_metrics_from_unified_source,
    recorded_error_reason,
)
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters import (
    report_content_emitter,
)
from automated_security_helper.plugin_modules.ash_builtin.reporters.report_content_emitter import (
    ReportContentEmitter,
)

pytestmark = pytest.mark.unit

FIT = ("timed_out", "it timed out after 300 s and was killed")

#: Each is a pair a results file could hold that the scan phase would never write: a
#: sentence it would refuse beside a code it would accept.
UNFIT_SENTENCES = [
    pytest.param(
        ("timed_out", "could not read /home/someone/out/x.sarif"), id="a-path"
    ),
    pytest.param(("timed_out", "could not read file:///etc/x"), id="a-file-uri"),
    pytest.param(("timed_out", "could not read C:\\scan\\out"), id="a-drive-path"),
    pytest.param(("timed_out", "line one\nline two"), id="two-lines"),
    pytest.param(("timed_out", "x" * 201), id="over-the-limit"),
]
#: And a code it would refuse beside a sentence it would accept.
UNFIT_CODES = [
    pytest.param(("Not A Code!", "it timed out"), id="a-malformed-code"),
    pytest.param(("../../etc/x", "it timed out"), id="a-path-as-the-code"),
    pytest.param(("timed out", "it timed out"), id="a-code-with-a-space"),
]
UNFIT = [*UNFIT_SENTENCES, *UNFIT_CODES]


def _planted_in(pair, *, home: str):
    """A scan whose only ERROR scanner carries *pair* in its row or in a report."""
    model = AshAggregatedResults(ash_config=get_default_config())
    code, sentence = pair
    if home == "row":
        model.scanner_results["example-tool"] = ScannerTargetStatusInfo(
            status=ScannerStatus.ERROR,
            error_reason_code=code,
            error_reason=sentence,
        )
        model.additional_reports["example-tool"] = {
            "source": {"scanner_name": "example-tool", "status": "ERROR"}
        }
    else:
        model.scanner_results["example-tool"] = ScannerTargetStatusInfo(
            status=ScannerStatus.ERROR
        )
        model.additional_reports["example-tool"] = {
            "source": {
                "scanner_name": "example-tool",
                "status": "ERROR",
                "error_reason_code": code,
                "error_reason": sentence,
            }
        }
    model._flat_cache = None
    return model


def _flat_row_under_code(code: str) -> dict:
    """The flat row of a scan whose metrics hold the fit sentence under *code*."""
    emitter = ReportContentEmitter(_planted_in(FIT, home="row"))
    for metrics in emitter.scanner_metrics:
        metrics.error_reason_code = code
    (row,) = emitter.get_scanner_results()
    return row


def _dropped_whole(row: dict) -> bool:
    """Whether a flat row carries neither the code nor the sentence of a reason."""
    return (row["error_reason_code"], row["error_reason"]) == (None, None)


#: How much of a planted value's first line shows that it was copied in part.
HEAD = 9


def _needles(value: str) -> list[str]:
    """What shows that *value* was copied: all of it, its first line, or its head."""
    value = value.strip()
    first_line = value.splitlines()[0] if value else ""
    return [needle for needle in (value, first_line, first_line[:HEAD]) if needle]


def _carries(code, sentence, pair) -> bool:
    """Whether a reason built from *pair* shows in (code, sentence), whole or in part.

    In part is the first line of a planted value, or the head of that line: an
    emitter that cuts a sentence at its line break, or at a length, still shows
    what it was meant to drop.
    """
    return (code, sentence) == pair or any(
        needle in (code or "") or needle in (sentence or "")
        for value in pair
        for needle in _needles(value)
    )


class TestAPairThatIsNotFitIsNoReason:
    @pytest.mark.parametrize("pair", UNFIT)
    @pytest.mark.parametrize("holder", ["a dict", "a row"])
    def test_the_reader_gives_none(self, pair, holder):
        code, sentence = pair
        value = (
            {"error_reason_code": code, "error_reason": sentence}
            if holder == "a dict"
            else ScannerTargetStatusInfo(
                status=ScannerStatus.ERROR,
                error_reason_code=code,
                error_reason=sentence,
            )
        )

        assert unified_metrics._reason_pair(value) is None

    @pytest.mark.parametrize("holder", ["a dict", "a row"])
    def test_control_a_fit_pair_is_read(self, holder):
        code, sentence = FIT
        value = (
            {"error_reason_code": code, "error_reason": sentence}
            if holder == "a dict"
            else ScannerTargetStatusInfo(
                status=ScannerStatus.ERROR,
                error_reason_code=code,
                error_reason=sentence,
            )
        )

        assert unified_metrics._reason_pair(value) == FIT

    @pytest.mark.parametrize("home", ["row", "report"])
    @pytest.mark.parametrize("pair", UNFIT)
    def test_nothing_is_recorded_for_the_scanner(self, pair, home):
        model = _planted_in(pair, home=home)

        assert recorded_error_reason(model, "example-tool") is None


class TestItNeverReachesWhatCopiesIt:
    """Where a reason is copied: the metrics, the rebuilt row, the rows ash.flat.json
    and the YAML report are written from, and the reports for people."""

    @pytest.mark.parametrize("home", ["row", "report"])
    @pytest.mark.parametrize("pair", UNFIT)
    def test_the_metrics_do_not_carry_it(self, pair, home):
        (metrics,) = [
            found
            for found in get_unified_scanner_metrics(_planted_in(pair, home=home))
            if found.scanner_name == "example-tool"
        ]

        assert not _carries(metrics.error_reason_code, metrics.error_reason, pair)

    @pytest.mark.parametrize("home", ["row", "report"])
    @pytest.mark.parametrize("pair", UNFIT)
    def test_the_rebuilt_row_does_not_carry_it(self, pair, home):
        rebuilt = populate_metrics_from_unified_source(_planted_in(pair, home=home))

        row = rebuilt.scanner_results["example-tool"]

        assert not _carries(row.error_reason_code, row.error_reason, pair)

    @pytest.mark.parametrize("home", ["row", "report"])
    @pytest.mark.parametrize("pair", UNFIT)
    def test_the_flat_rows_do_not_carry_it(self, pair, home):
        (row,) = ReportContentEmitter(
            _planted_in(pair, home=home)
        ).get_scanner_results()

        assert not _carries(row["error_reason_code"], row["error_reason"], pair)

    @pytest.mark.parametrize("pair", UNFIT)
    def test_the_flat_rows_are_checked_again_whatever_the_metrics_hold(self, pair):
        """A second layer: the emitter drops a pair that fails even when the metrics
        it was handed hold one (a row built any other way). The pair goes whole: an
        unfit sentence takes its fit code with it, and an unfit code takes its fit
        sentence."""
        model = _planted_in(FIT, home="row")
        emitter = ReportContentEmitter(model)
        for metrics in emitter.scanner_metrics:
            metrics.error_reason_code, metrics.error_reason = pair

        (row,) = emitter.get_scanner_results()

        assert (row["error_reason_code"], row["error_reason"]) == (None, None)

    @pytest.mark.parametrize("pair", UNFIT_CODES)
    def test_a_half_checked_pair_is_dropped_whole(self, pair):
        """A fit sentence under an unfit code is not shown under a code it was not
        recorded with, and the unfit code is not shown either."""
        row = _flat_row_under_code(pair[0])

        assert _dropped_whole(row), (row["error_reason_code"], row["error_reason"])

    @pytest.mark.parametrize(
        "emitter_keeps",
        [
            pytest.param(lambda code, sentence: (code, None), id="the-code-only"),
            pytest.param(
                lambda code, sentence: (None, sentence), id="the-sentence-only"
            ),
        ],
    )
    @pytest.mark.parametrize("pair", UNFIT_CODES)
    def test_control_an_emitter_that_drops_half_of_it_is_found(
        self, pair, emitter_keeps, monkeypatch
    ):
        """The check above fails for an emitter that drops only the sentence of a
        malformed pair and keeps its code, or only the code and keeps the sentence."""
        monkeypatch.setattr(report_content_emitter, "fit_error_reason", emitter_keeps)

        row = _flat_row_under_code(pair[0])

        assert not _dropped_whole(row)


class TestTheCarriesCheckFindsACopyWholeOrInPart:
    """``_carries`` says whether a copy of an unfit pair reached an output, so it
    finds a partial copy as well as a whole one, and nothing that is not a copy."""

    @pytest.mark.parametrize(
        "code, sentence, pair",
        [
            pytest.param(
                "../../etc/x",
                "it timed out",
                ("../../etc/x", "it timed out"),
                id="the-pair",
            ),
            pytest.param(
                "../../etc/x", None, ("../../etc/x", "it timed out"), id="its-code"
            ),
            pytest.param(
                None, "it timed out", ("../../etc/x", "it timed out"), id="its-sentence"
            ),
            pytest.param(
                None,
                "line one",
                ("timed_out", "line one\nline two"),
                id="the-first-line-of-it",
            ),
            pytest.param(
                None, "x" * 200, ("timed_out", "x" * 201), id="a-cut-of-a-long-value"
            ),
            pytest.param(
                None, "x" * 9, ("timed_out", "x" * 201), id="the-head-of-a-long-value"
            ),
        ],
    )
    def test_each_is_found(self, code, sentence, pair):
        assert _carries(code, sentence, pair)

    @pytest.mark.parametrize(
        "code, sentence",
        [
            pytest.param(None, None, id="nothing"),
            pytest.param(*FIT, id="a-fit-reason-of-its-own"),
        ],
    )
    def test_nothing_else_is_found(self, code, sentence):
        assert not _carries(code, sentence, ("Not A Code!", "line one\nline two"))


class TestControlAFitPairIsCarriedThrough:
    @pytest.mark.parametrize("home", ["row", "report"])
    def test_every_place_carries_it(self, home):
        model = _planted_in(FIT, home=home)

        assert recorded_error_reason(model, "example-tool") == FIT
        (metrics,) = [
            found
            for found in get_unified_scanner_metrics(model)
            if found.scanner_name == "example-tool"
        ]
        assert (metrics.error_reason_code, metrics.error_reason) == FIT
        row = populate_metrics_from_unified_source(model).scanner_results[
            "example-tool"
        ]
        assert (row.error_reason_code, row.error_reason) == FIT
        (flat,) = ReportContentEmitter(model).get_scanner_results()
        assert (flat["error_reason_code"], flat["error_reason"]) == FIT
