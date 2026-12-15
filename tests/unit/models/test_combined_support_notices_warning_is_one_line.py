"""The warning for a notice the runs did not read alike is one line, whatever an id holds.

Why this exists
---------------
``combined_support_notices`` names the notice id and the ids of the upgrade paths it
leaves out in a warning. A newline in an id would start a log line the id chose, and
a CI runner reads a log line that begins with ``::`` as a workflow command. So the
warning is written on one line, with each newline in it shown as an escape.

The model refuses an id that holds a control character whenever it validates a notice
or an upgrade path, in a constructor call and in ``model_validate`` alike. A notice
built without validation takes another route: ``combined_support_notices`` takes an
item that is already a ``SupportNotice`` as it is, so the id of such a notice reaches
the warning unchecked. These tests build their notices that way, with ``model_copy``
and an update, which runs no validator, so they pin the warning's part: every id is
written on one line. The refusal has its own tests, in
``test_a_support_notice_id_holds_no_control_character.py``.
"""

import pytest

from automated_security_helper.models.asharp_model import combined_support_notices
from tests.unit.models._support_notice_helpers import (
    CPU_ID,
    cpu_notice,
    cpu_notice_of_two_hosts,
    said_about,
    upgrade_path,
)

pytestmark = pytest.mark.unit

FORGED_ID = "host.cpu.forged\n::error::planted"


def unvalidated(record, **fields):
    """``record`` with ``fields`` set and no validator run.

    ``model_copy(update=...)`` stores what it is given as it is, so an id the model
    refuses when it validates a notice or an upgrade path is kept, as it is in a
    notice that was built without validation.
    """
    return record.model_copy(update=fields)


def test_a_notice_id_with_a_newline_cannot_start_a_log_line(capture):
    near = unvalidated(cpu_notice(found="avx2 is missing."), id=FORGED_ID)
    far = unvalidated(cpu_notice(found="avx is missing."), id=FORGED_ID)

    combined_support_notices([[near], [far]], labels=["shard 1", "shard 2"])

    said = said_about(capture, "host.cpu.forged")
    assert len(said) == 1, said
    assert said[0].splitlines() == [said[0]], said[0]
    assert "\\x0a::error::planted" in said[0], said[0]
    assert not any(line.startswith("::") for line in said[0].splitlines())


def test_an_upgrade_path_id_with_a_newline_cannot_start_a_log_line(capture):
    hostile = "ci-runner\n::add-mask::planted"
    path = unvalidated(
        upgrade_path("ci-runner", "ci-runner", "Run it in CI."), id=hostile
    )
    near = unvalidated(cpu_notice(paths=[]), paths=[path])
    far = cpu_notice(paths=[])

    combined_support_notices([[near], [far]], labels=["shard 1", "shard 2"])

    said = said_about(capture, CPU_ID)
    assert len(said) == 1, said
    assert said[0].splitlines() == [said[0]], said[0]
    assert "\\x0a::add-mask::planted" in said[0], said[0]
    assert not any(line.startswith("::") for line in said[0].splitlines())


def test_the_warning_for_ordinary_ids_is_the_same_sentence(capture):
    """The control: nothing a one-line rendering changes is in an ordinary id."""
    near, far = cpu_notice_of_two_hosts()

    combined_support_notices([[near], [far]], labels=["shard 1", "shard 2"])

    expected = (
        f"Support notice '{CPU_ID}' was recorded by shard 1 and shard 2, and they did "
        "not read it alike. The combined record leaves out found and "
        "facts.cpu_level, so it holds only what every one of them recorded."
    )
    assert said_about(capture, CPU_ID) == [expected]
