"""Keep the failure reports of the tests in this directory sendable by pytest-xdist.

The wrapper below passes each report pytest builds for a test under this directory to
guard_report (dl_kit/dl_report_guard.py), which writes a lone surrogate in the
report's failure text or captured sections as a backslash escape. Without it, a worker
that holds such a report cannot send it: execnet encodes text as UTF-8, so the send
raises, pytest reports an internal error and the worker's later results are lost.
tests/conftest.py already writes a worker's captured sections this way; the failure
text had no such step.

Tests under scanner_outputs/ are left out: their reports reach pytest as their own
tests build them.

The wrapper is tryfirst, so it sits outside every other wrapper of the hook, whatever
order they were registered in. tests/conftest.py's wrapper redacts environment values
by matching them as written in the report's text, so its redaction is finished before
this wrapper writes any character another way, and a wrapper registered after this
file has made its changes to the report by the time this one looks at it.
"""

from pathlib import Path

import pytest

from tests.unit.data_loss.dl_kit.dl_report_guard import guard_report

_THIS_DIRECTORY = Path(__file__).parent
_LEFT_OUT = "scanner_outputs"


def _is_guarded(path: Path) -> bool:
    """Whether the reports of a test at *path* go through guard_report.

    That is every test under this directory except the ones under scanner_outputs/.
    The path is compared by its parts, not as a string prefix, so a directory whose
    name merely starts like one of these two is not mistaken for it.
    """
    try:
        below = path.relative_to(_THIS_DIRECTORY)
    except ValueError:
        return False
    return below.parts[:1] != (_LEFT_OUT,)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(item):
    """The report pytest built for *item*, made sendable when *item* is guarded."""
    report = yield
    if report is not None and _is_guarded(item.path):
        report = guard_report(report)
    return report
