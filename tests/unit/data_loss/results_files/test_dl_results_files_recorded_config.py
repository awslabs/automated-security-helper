"""The configuration a results file records, read back.

A results file keeps the config its scan ran with. A recorded environment
reference where a fixed choice is required cannot be held, so the field reads as
its default (config/recorded_config.py). When the reference sits inside a list,
the whole list reads as its default: that rule is kept, and the read now says
how many entries it left out.
"""

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError
from typer.testing import CliRunner

from automated_security_helper.config.recorded_config import (
    without_unreadable_references,
)
from automated_security_helper.models.asharp_model import AshAggregatedResults
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    dl_settings,
    json_text,
    with_value_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.results_files.dl_results_files_fixtures import (
    RESULTS_NAME,
    ROWS,
    RULES,
    row_names,
    rule_ids,
    valid_results_document,
    write_results,
)

pytestmark = pytest.mark.unit

DATABASES = ["grype-db", "trivy-db", "semgrep-offline-rules"]
REFERENCE = "${ASH_STALE_POLICY}"


def _override(database: str, policy: str = "warn") -> dict:
    return {
        "database": database,
        "policy": policy,
        "expiration": "2099-01-01",
        "reason": "upstream paused",
    }


def _with_overrides(entries: list) -> dict:
    document = valid_results_document()
    document["ash_config"] = {
        "project_name": "demo",
        "content_db_staleness_overrides": entries,
    }
    return document


def _with_ash_config(config: dict) -> dict:
    document = valid_results_document()
    document["ash_config"] = {"project_name": "demo", **config}
    return document


def _read(document):
    return AshAggregatedResults.model_validate(document)


def test_the_valid_overrides_are_kept_in_order_with_no_warning(capture):
    model = _read(_with_overrides([_override(name) for name in DATABASES]))

    assert [
        entry.database for entry in model.ash_config.content_db_staleness_overrides
    ] == DATABASES
    assert_no_ash_warning(capture)


def test_a_reference_in_one_list_entry_takes_the_list_out_and_says_how_many(capture):
    entries = [_override(name) for name in DATABASES]
    entries[1]["policy"] = REFERENCE

    model = _read(_with_overrides(entries))

    assert model.ash_config.content_db_staleness_overrides == []
    assert model.ash_config._unreadable_references == [
        ("content_db_staleness_overrides", REFERENCE)
    ]
    assert rule_ids(model) == RULES
    assert row_names(model) == ROWS
    assert_ash_warning_naming(capture, "content_db_staleness_overrides", "3 entries")


@given(
    position=st.integers(min_value=0, max_value=len(DATABASES) - 1),
    count=st.integers(min_value=1, max_value=len(DATABASES)),
)
@dl_settings(uses_tmp_path=False)
def test_the_count_is_the_list_whatever_the_position_of_the_reference(position, count):
    import logging

    from automated_security_helper.utils.log import ASH_LOGGER

    position = min(position, count - 1)
    entries = [_override(name) for name in DATABASES[:count]]
    entries[position]["policy"] = REFERENCE
    seen: list = []

    class _Keep(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())

    handler = _Keep(level=logging.WARNING)
    ASH_LOGGER.addHandler(handler)
    try:
        model = _read(_with_overrides(entries))
    finally:
        ASH_LOGGER.removeHandler(handler)

    assert model.ash_config.content_db_staleness_overrides == []
    noun = "entry" if count == 1 else "entries"
    assert any(f"{count} {noun}" in message for message in seen), seen


def test_a_reference_that_is_the_list_item_takes_the_list_out_and_says_how_many(
    capture,
):
    document = _with_ash_config(
        {"output_formats": ["sarif", "${ASH_REPORT_FORMAT}", "html"]}
    )

    model = _read(document)

    assert model.ash_config._unreadable_references == [
        ("output_formats", "${ASH_REPORT_FORMAT}")
    ]
    assert_ash_warning_naming(capture, "output_formats", "3 entries")
    assert_not_echoed(ash_messages(capture))


def test_the_rule_reports_the_size_of_the_list_it_removed():
    class _Refusal:
        def errors(self):
            return [
                {
                    "type": "literal_error",
                    "loc": ("content_db_staleness_overrides", 1, "policy"),
                    "input": REFERENCE,
                }
            ]

    entries = [_override(name) for name in DATABASES]
    entries[1]["policy"] = REFERENCE
    data = {"content_db_staleness_overrides": entries, "project_name": "demo"}
    removed: dict = {}

    kept, found = without_unreadable_references(
        data, _Refusal(), removed_entries=removed
    )

    assert "content_db_staleness_overrides" not in kept
    assert found == [("content_db_staleness_overrides", REFERENCE)]
    assert removed == {"content_db_staleness_overrides": 3}


def test_a_reference_that_is_not_in_a_list_reports_no_size():
    class _Refusal:
        def errors(self):
            return [
                {
                    "type": "literal_error",
                    "loc": ("severity_threshold",),
                    "input": "${ASH_SEVERITY}",
                }
            ]

    removed: dict = {}

    without_unreadable_references(
        {"severity_threshold": "${ASH_SEVERITY}"}, _Refusal(), removed_entries=removed
    )

    assert removed == {}


def test_ash_report_refuses_results_whose_recorded_list_could_not_be_read(tmp_path):
    from automated_security_helper.cli.main import app

    entries = [_override(name) for name in DATABASES]
    entries[1]["policy"] = REFERENCE
    out = tmp_path / "out"
    write_results(out / RESULTS_NAME, _with_overrides(entries))

    result = CliRunner().invoke(
        app, ["report", "--format", "yaml", "--output-dir", str(out)]
    )

    assert result.exit_code != 0, result.output
    assert "content_db_staleness_overrides" in result.output


# --- the stored config read back with a wrong or unknown element (pins) -----


def test_an_unknown_key_in_a_stored_suppression_is_kept_and_named(capture):
    entries = [
        {"rule_id": rule, "path": f"{name}.py", "reason": "reviewed"}
        for rule, name in zip(RULES, "abc")
    ]
    entries[1]["x_note"] = CANARY
    document = _with_ash_config({"global_settings": {"suppressions": entries}})

    model = _read(document)

    assert len(model.ash_config.global_settings.suppressions) == 3
    assert_ash_warning_naming(capture, "The configuration stored in these results has")
    assert_not_echoed(ash_messages(capture))


def test_a_stored_severity_that_is_not_a_choice_refuses_the_whole_file():
    document = _with_ash_config({"global_settings": {"severity_threshold": "SEVERE"}})

    with pytest.raises(ValidationError) as excinfo:
        _read(document)

    assert "ash_config" in str(excinfo.value)


def test_a_stored_suppression_list_of_the_wrong_type_refuses_the_whole_file():
    document = _with_ash_config({"global_settings": {"suppressions": "B101"}})

    with pytest.raises(ValidationError):
        _read(document)


def test_a_stored_expiration_that_is_not_a_date_is_kept_and_named(capture):
    entries = [
        {"rule_id": rule, "path": f"{name}.py", "reason": "reviewed"}
        for rule, name in zip(RULES, "abc")
    ]
    entries[1]["expiration"] = "TBD"
    document = _with_ash_config({"global_settings": {"suppressions": entries}})

    model = _read(document)

    assert len(model.ash_config.global_settings.suppressions) == 3
    assert_ash_warning_naming(capture, "suppressions[1].expiration")


def test_the_text_of_a_valid_document_with_a_recorded_config_round_trips(capture):
    document = _with_overrides([_override(name) for name in DATABASES])

    model = AshAggregatedResults.model_validate_json(json_text(document))

    assert len(model.ash_config.content_db_staleness_overrides) == 3
    assert_no_ash_warning(capture)
    assert json.loads(json_text(with_value_at(document, "/name", "x")))["name"] == "x"
