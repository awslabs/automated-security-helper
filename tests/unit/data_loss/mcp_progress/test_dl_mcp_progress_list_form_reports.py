"""A list-form or null scanner report is in spec, and the stop check passes it over.

A scanner's entry in the results' additional reports is the scanner's own output,
and the results model reads it as it stands: a null entry is skipped, and a list is
a list-form report of findings. Neither holds a per-target stop record, so the stop
check has nothing to read in it and says nothing, and another scanner's stop record
is still read. An entry that is a string, a number or a boolean is not in spec, and
is named.
"""

import copy

import pytest

from automated_security_helper.utils.scan_completeness import (
    scan_incompleteness,
    scanners_that_could_not_stop,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import reports_model

pytestmark = pytest.mark.unit

PLUGIN = "example-plugin"
STOP_REASON = "the tool (process 4242) could not be stopped and may still be running"
UNREADABLE = "the stop check cannot read it"

# One scanner whose tool could not be stopped: its row must survive whatever the
# entry of the scanner beside it holds.
SIBLING = {
    "semgrep": {
        "source": {
            "scanner_name": "semgrep",
            "target_type": "source",
            "status": "ERROR",
            "could_not_stop": STOP_REASON,
        }
    }
}

FINDINGS = [
    {"id": "p-1", "title": "weak hash", "severity": "HIGH", "file_path": "a.py"},
    {"id": "p-2", "title": "plain text", "severity": "MEDIUM", "file_path": "b.py"},
]


def _reports(entry):
    """The sibling's valid stop record, and *entry* under the plugin's key."""
    return {**copy.deepcopy(SIBLING), PLUGIN: copy.deepcopy(entry)}


def test_a_list_form_report_gives_the_stop_check_nothing_to_say(capture):
    result = scan_incompleteness(reports_model(_reports(FINDINGS)), gate=True)

    assert list(result.could_not_stop) == [("semgrep", STOP_REASON)]
    said = [message for message in captured_messages(capture) if UNREADABLE in message]
    assert said == [], said


def test_a_null_entry_gives_the_stop_check_nothing_to_say(capture):
    rows = scanners_that_could_not_stop(reports_model(_reports(None)))

    assert rows == [("semgrep", STOP_REASON)]
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        pytest.param("findings " + CANARY, "str", id="a-string"),
        pytest.param(7, "int", id="a-number"),
        pytest.param(True, "bool", id="a-boolean"),
    ],
)
def test_an_entry_that_is_neither_a_list_nor_an_object_is_still_named(
    capture, value, kind
):
    rows = scanners_that_could_not_stop(reports_model(_reports(value)))

    assert rows == [("semgrep", STOP_REASON)]
    assert_ash_warning_naming(
        capture,
        f"additional_reports['{PLUGIN}']",
        f"is a {kind}",
        "not an object",
        UNREADABLE,
    )
    assert_not_echoed(ash_messages(capture) + [reason for _name, reason in rows])
