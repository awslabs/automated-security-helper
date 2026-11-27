"""The trend series cut: one foreign record cuts every older valid record.

The cut keeps its rule. Every case builds four records, makes one wrong, and
asserts that the rule's result holds and that every run the cut leaves out is
named with the findings it held. A record whose rows repeat an id never reaches
the cut: the history read leaves it out and names it, and the trend is built
from the others.

The last cases are about a flag in a row written as something other than true or
false: the run and field are named, the suppression flag reads as not
suppressed, and the two identity flags read as they always have.
"""

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.utils.finding_trend import (
    TrendRefusal,
    build_trend,
    longest_compatible_suffix,
    run_from_record,
    runs_and_recorded_from_history,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    dl_settings,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
    ash_warnings,
)
from tests.unit.data_loss.scan_history.dl_history_records import (
    record_id,
    run_record,
    write_history,
)

pytestmark = pytest.mark.unit


def _records(mutate=None):
    records = [
        run_record(1, rows=2),
        run_record(2, rows=1),
        run_record(3, rows=3),
        run_record(4, rows=3),
    ]
    if mutate is not None:
        records[1] = mutate(records[1])
    return records


def _runs(records):
    return [run_from_record(r, r["report_id"]) for r in records]


def test_four_records_of_one_project_are_all_kept(capture):
    kept, cut = longest_compatible_suffix(_runs(_records()))

    assert len(kept) == 4
    assert cut == []
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        pytest.param(
            lambda r: with_value_at(r, "/project_name", "other"),
            "the results name different projects",
            id="bad-enum",
        ),
        pytest.param(
            lambda r: with_value_at(r, "/project_name", CANARY),
            "the results name different projects",
            id="bad-enum-canary",
        ),
        pytest.param(
            lambda r: with_value_at(r, "/workspace_project", 5),
            "cannot mix standalone and workspace project results",
            id="wrong-type",
        ),
        pytest.param(
            lambda r: with_value_at(r, "/workspace_project", ""),
            "cannot mix standalone and workspace project results",
            id="empty-field",
        ),
    ],
)
def test_a_foreign_record_cuts_every_older_run_and_all_are_named(
    capture, mutate, reason
):
    records = _records(mutate)

    kept, cut = longest_compatible_suffix(_runs(records))

    assert cut == [record_id(1), record_id(2)]
    assert [run.label for run in kept] == [record_id(3), record_id(4)]
    assert_ash_warning_naming(
        capture, record_id(1), record_id(2), "3 finding(s)", reason
    )
    assert_not_echoed(ash_messages(capture))


def test_a_record_that_names_no_project_joins_the_series(capture):
    records = _records(lambda r: without_member(r, "/project_name"))

    kept, cut = longest_compatible_suffix(_runs(records))

    assert cut == []
    assert len(kept) == 4
    assert_no_ash_warning(capture)


def test_an_older_run_that_repeats_a_report_id_is_cut_and_named(capture):
    runs = _runs(_records())
    runs.insert(0, run_from_record(run_record(4), "r4-again"))

    kept, cut = longest_compatible_suffix(runs)

    assert cut == ["r4-again"]
    assert len(kept) == 4
    assert_ash_warning_naming(
        capture, "r4-again", "it repeats the report id of a newer run"
    )


def test_two_rows_of_one_record_sharing_an_id_refuse_the_whole_trend():
    """Runs handed in directly, as results files are, keep the trend's refusal.

    A recorded history never gets here with such a record: its reader leaves the
    record out (the rows below).
    """
    records = _records()
    records[2]["findings"][1]["id"] = records[2]["findings"][0]["id"]
    kept, cut = longest_compatible_suffix(_runs(records))

    assert cut == []
    with pytest.raises(TrendRefusal) as excinfo:
        build_trend(kept)

    assert "duplicate finding IDs" in str(excinfo.value)
    assert record_id(3) in str(excinfo.value)


def test_a_record_that_repeats_an_id_is_left_out_of_the_history_and_named(
    tmp_path, capture
):
    records = _records()
    for position in (0, 1):
        records[2]["findings"][position]["id"] = CANARY
    write_history(tmp_path, records)

    runs, recorded = runs_and_recorded_from_history(tmp_path)

    assert recorded == 4
    assert [run.label for run in runs] == [record_id(1), record_id(2), record_id(4)]
    assert_ash_warning_naming(
        capture,
        record_id(3) + ".json",
        "its findings at /findings/0 and /findings/1 have the same id",
        "all 3 of its findings",
    )
    assert_not_echoed(ash_messages(capture))
    # What is left is one series: nothing is cut and the trend builds from it.
    kept, cut = longest_compatible_suffix(runs)
    assert cut == []
    trend = build_trend(kept)
    assert [(run["label"], run["findings"]) for run in trend.runs] == [
        (record_id(1), 2),
        (record_id(2), 1),
        (record_id(4), 3),
    ]


def test_the_trend_command_builds_the_trend_from_the_records_it_could_read(
    tmp_path, capture
):
    records = _records()
    records[2]["findings"][1]["id"] = records[2]["findings"][0]["id"]
    write_history(tmp_path, records)

    response = CliRunner().invoke(
        app, ["results", "trend", "--history", str(tmp_path), "--format", "json"]
    )

    assert response.exit_code == 0, response.output
    payload = json.loads(response.stdout)
    assert payload["unreadable_records"] == 1
    assert payload["history_cut"] == []
    assert [run["label"] for run in payload["runs"]] == [
        record_id(1),
        record_id(2),
        record_id(4),
    ]
    assert [run["findings"] for run in payload["runs"]] == [2, 1, 3]
    assert_ash_warning_naming(
        capture, record_id(3), "its findings at /findings/0 and /findings/1"
    )


def _without_ids(record, *positions):
    for position in positions:
        record = without_member(record, f"/findings/{position}/id")
    return record


@pytest.mark.parametrize(
    ("mutate", "needle"),
    [
        pytest.param(
            lambda r: _without_ids(r, 0, 1),
            "its findings at /findings/0 and /findings/1 both have no id",
            id="two-rows-without-an-id",
        ),
        pytest.param(
            lambda r: with_value_at(_without_ids(r, 0), "/findings/2/id", None),
            "its findings at /findings/0 and /findings/2 both have no id",
            id="a-row-without-an-id-and-a-row-with-a-null-id",
        ),
    ],
)
def test_a_missing_id_counts_as_one_value_as_the_trend_counts_it(
    tmp_path, capture, mutate, needle
):
    records = _records()
    records[2] = mutate(records[2])
    write_history(tmp_path, records)

    runs, recorded = runs_and_recorded_from_history(tmp_path)

    assert recorded == 4
    assert [run.label for run in runs] == [record_id(1), record_id(2), record_id(4)]
    assert_ash_warning_naming(
        capture, record_id(3) + ".json", needle, "all 3 of its findings"
    )


def test_one_row_with_no_id_is_read_as_before(tmp_path, capture):
    records = _records()
    records[2] = _without_ids(records[2], 1)
    write_history(tmp_path, records)

    runs, recorded = runs_and_recorded_from_history(tmp_path)

    assert recorded == 4
    assert [run.label for run in runs] == [record_id(n) for n in (1, 2, 3, 4)]
    assert_no_ash_warning(capture)


def test_the_newest_run_being_the_odd_one_leaves_one_run_and_the_command_refuses(
    tmp_path, capture
):
    records = _records()
    records[3] = with_value_at(records[3], "/project_name", "other")
    write_history(tmp_path, records)

    kept, cut = longest_compatible_suffix(_runs(records))
    assert len(kept) == 1
    assert len(cut) == 3
    assert_ash_warning_naming(capture, "6 finding(s)", record_id(1), record_id(3))

    response = CliRunner().invoke(
        app, ["results", "trend", "--history", str(tmp_path), "--format", "json"]
    )
    assert response.exit_code == 1
    assert "only 1 of the recorded runs form one series" in response.output


def test_the_trend_command_reports_the_cut_beside_its_own_list(tmp_path, capture):
    write_history(
        tmp_path, _records(lambda r: with_value_at(r, "/project_name", "other"))
    )

    response = CliRunner().invoke(
        app, ["results", "trend", "--history", str(tmp_path), "--format", "json"]
    )

    assert response.exit_code == 0, response.output
    payload = json.loads(response.stdout)
    assert payload["history_cut"] == [record_id(1), record_id(2)]
    assert [run["findings"] for run in payload["runs"]] == [3, 3]
    assert_ash_warning_naming(capture, record_id(1), record_id(2), "3 finding(s)")


@given(counts=st.lists(st.integers(1, 3), min_size=3, max_size=6), data=st.data())
@dl_settings(uses_tmp_path=True)
def test_the_cut_names_every_run_up_to_the_foreign_one(capture, counts, data):
    capture.clear()
    n = len(counts)
    k = data.draw(st.integers(0, n - 2))
    records = [run_record(index + 1, rows=count) for index, count in enumerate(counts)]
    records[k] = with_value_at(records[k], "/project_name", "other")
    labels = [r["report_id"] for r in records]

    kept, cut = longest_compatible_suffix(_runs(records))

    assert [run.label for run in kept] == labels[k + 1 :]
    assert cut == labels[: k + 1]
    # The total in the warning's own words: a run's "(N finding(s))" entry, which
    # the same warning lists, cannot meet it.
    assert_ash_warning_naming(
        capture, *labels[: k + 1], f"holding {sum(counts[: k + 1])} finding(s) in all"
    )


# ---------------------------------------------------------------------------
# A flag written as something other than true or false is named, with its run and
# field. The suppression flag then reads as not suppressed; the two identity flags
# are read as before.


def _records_with_flag(field, value):
    """Four records whose third run's second finding writes *field* as *value*.

    The flag has to decide something in the trend, or reading the text as a
    real false would leave the trend unchanged and the row green:

    - ``is_suppressed`` enters the series rows of the finding directly.
    - ``has_identity``: the fourth run rewords the same finding. Two findings
      that share an id and both have an identity pair by id only when their
      messages agree, so with the flag true the pair is split (fixed and new)
      and with it false the pair is kept (carried).
    - ``has_fingerprint_identity``: the same rewording, with the fourth run's
      finding fingerprinted. A pair is split unless BOTH sides are
      fingerprinted, so the third run's flag alone decides whether it is kept.
    """
    records = _records()
    if field in ("has_identity", "has_fingerprint_identity"):
        records[3]["findings"][1]["identity_message"] = "finding 1 reworded"
    if field == "has_fingerprint_identity":
        records[3]["findings"][1]["has_fingerprint_identity"] = True
    records[2]["findings"][1][field] = value
    return records


@pytest.mark.parametrize("value", ["false", "true", 1, CANARY])
def test_a_suppression_flag_that_is_not_a_boolean_is_read_as_not_suppressed(
    capture, value
):
    trend = build_trend(_runs(_records_with_flag("is_suppressed", value)))

    assert_ash_warning_naming(
        capture,
        f"Run {record_id(3)}",
        "'is_suppressed'",
        "/findings/1",
        "it is read as not suppressed",
    )
    assert len(ash_warnings(capture)) == 1
    assert_not_echoed(ash_messages(capture))
    # Only a real true suppresses: a text or a number reads the same as a real
    # false, and not as a real true. The second comparison is the control: on
    # this fixture the flag decides the trend, so a reading of the value as
    # suppressed would show here as an equal trend.
    assert trend == build_trend(_runs(_records_with_flag("is_suppressed", False)))
    assert trend != build_trend(_runs(_records_with_flag("is_suppressed", True)))


@pytest.mark.parametrize("value", ["false", CANARY])
@pytest.mark.parametrize("field", ["has_identity", "has_fingerprint_identity"])
def test_an_identity_flag_written_as_text_is_named_and_read_as_before(
    capture, field, value
):
    trend = build_trend(_runs(_records_with_flag(field, value)))

    assert_ash_warning_naming(
        capture,
        f"Run {record_id(3)}",
        f"'{field}'",
        "/findings/1",
        "any non-empty text counts as true",
    )
    assert len(ash_warnings(capture)) == 1
    assert_not_echoed(ash_messages(capture))
    # Read as before: the text counts as true, so the run reads the same as
    # one that wrote the flag as a real true.
    assert trend == build_trend(_runs(_records_with_flag(field, True)))
    # The control: on this fixture the flag decides the trend, so a reading of
    # the text as false would show here as an equal trend.
    assert trend != build_trend(_runs(_records_with_flag(field, False)))


def test_real_booleans_give_no_warning(capture):
    records = _records()
    records[2]["findings"][1]["is_suppressed"] = True
    records[2]["findings"][1]["has_identity"] = False

    build_trend(_runs(records))

    assert_no_ash_warning(capture)
