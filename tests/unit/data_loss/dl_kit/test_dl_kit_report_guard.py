"""The report guard: a failure report that holds a lone surrogate can be sent.

A pytest-xdist worker sends each report to its controller through execnet, which
encodes every str as strict UTF-8. These cases build reports directly, send them the
way a worker does (_sent), and check what dl_report_guard.py and the wrapper in
tests/unit/data_loss/conftest.py do to them.

The conftest is imported here by its dotted path. That makes this module's copy of it
a second one: pytest hooks up the copy it imported itself, and the two are the same
code, so the wrapper and the directory decision tested here are the real ones.
"""

from pathlib import Path
from types import SimpleNamespace

import execnet
import pluggy
import pytest
from _pytest import hookspec as hook_specs
from _pytest.reports import TestReport
from _pytest.reports import pytest_report_to_serializable as serialize_report

from tests.unit.data_loss import conftest as data_loss_conftest
from tests.unit.data_loss.dl_kit.dl_report_guard import (
    escape_lone_surrogates,
    guard_report,
)

pytestmark = pytest.mark.unit

_BACKSLASH = chr(92)
_FIRST = chr(0xD800)
_LAST = chr(0xDFFF)
_BYTE_80 = chr(0xDC80)
_ACCENT = chr(0xE9)
_EMOJI = chr(0x1F600)
_ESCAPED_FIRST = _BACKSLASH + "ud800"
_ESCAPED_LAST = _BACKSLASH + "udfff"
_ESCAPED_BYTE_80 = _BACKSLASH + "udc80"

_DATA_LOSS_DIRECTORY = Path(data_loss_conftest.__file__).parent
_TEST_FILE = "tests/unit/data_loss/environment/test_x.py"
# The fields a guarded report must come back with as the very objects it had.
_NEVER_ASSIGNED = (
    "outcome",
    "nodeid",
    "location",
    "when",
    "duration",
    "start",
    "stop",
    "keywords",
    "user_properties",
)


def _report(longrepr, *, outcome="failed", sections=()):
    """A call-phase report like pytest's, each field holding a distinct value."""
    return TestReport(
        nodeid=_TEST_FILE + "::test_x",
        location=(_TEST_FILE, 6, "test_x"),
        keywords={"test_x": 1, "unit": 1},
        outcome=outcome,
        longrepr=longrepr,
        when="call",
        sections=sections,
        duration=1.5,
        start=10.0,
        stop=11.5,
        user_properties=[("property", "value")],
    )


def _longrepr(kind, text):
    """A longrepr of a shape pytest gives a report, with *text* in it."""
    if kind == "none":
        return None
    if kind == "text":
        return "E   " + text
    if kind == "path-line-reason":
        return (_TEST_FILE, 12, "Skipped: " + text)
    assert kind == "traceback", kind
    with pytest.raises(ValueError) as caught:
        raise ValueError(text)
    return caught.getrepr(style="short")


def _sent(report):
    """The bytes a worker puts on the wire for *report*."""
    return execnet.dumps(serialize_report(report))


def _through_the_wrapper(item_path, report):
    """What the conftest's wrapper returns for a report of the test at *item_path*."""
    item = SimpleNamespace(path=item_path)
    wrapper = data_loss_conftest.pytest_runtest_makereport(item)
    next(wrapper)
    try:
        wrapper.send(report)
    except StopIteration as finished:
        return finished.value
    raise AssertionError("the wrapper yielded a second time")


# The escape.


@pytest.mark.parametrize(
    "text, expected",
    [
        pytest.param(_FIRST, _ESCAPED_FIRST, id="first-surrogate"),
        pytest.param(_LAST, _ESCAPED_LAST, id="last-surrogate"),
        pytest.param(_BYTE_80, _ESCAPED_BYTE_80, id="escaped-byte"),
        pytest.param("a" + _FIRST + "b", "a" + _ESCAPED_FIRST + "b", id="in-text"),
        pytest.param(
            _FIRST + _LAST,
            _ESCAPED_FIRST + _ESCAPED_LAST,
            id="two-in-a-row",
        ),
        pytest.param(
            "a" + _ACCENT + _EMOJI + _FIRST,
            "a" + _ACCENT + _EMOJI + _ESCAPED_FIRST,
            id="beside-other-characters",
        ),
    ],
)
def test_each_lone_surrogate_is_written_as_its_backslash_escape(text, expected):
    escaped = escape_lone_surrogates(text)
    assert escaped == expected
    assert escaped.encode("utf-8").decode("utf-8") == escaped


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("plain text", id="ascii"),
        pytest.param("caf" + _ACCENT, id="accent"),
        pytest.param("smile " + _EMOJI, id="astral-character"),
        pytest.param(chr(0xD7FF), id="just-below-the-range"),
        pytest.param(chr(0xE000), id="just-above-the-range"),
        pytest.param(_ESCAPED_FIRST, id="text-spelling-an-escape"),
        pytest.param("", id="empty"),
    ],
)
def test_text_that_encodes_cleanly_comes_back_as_the_same_object(text):
    assert escape_lone_surrogates(text) is text


def test_escaping_a_second_time_changes_nothing():
    once = escape_lone_surrogates("a" + _FIRST + _BYTE_80)
    assert once == "a" + _ESCAPED_FIRST + _ESCAPED_BYTE_80
    assert escape_lone_surrogates(once) is once


# A report as a worker sends it.


@pytest.mark.parametrize("kind", ["text", "traceback"])
def test_a_report_with_a_lone_surrogate_is_sendable_only_after_the_guard(kind):
    report = _report(_longrepr(kind, "cannot read name-" + _FIRST))
    text = report.longreprtext
    assert _FIRST in text

    # Before the guard, execnet refuses the text and says why.
    with pytest.raises(execnet.DumpError) as refused:
        _sent(report)
    assert isinstance(refused.value.__cause__, UnicodeEncodeError)

    # After it, the same two calls return bytes and the text arrives escaped.
    assert guard_report(report) is report
    sent = _sent(report)
    assert isinstance(sent, bytes)
    arrived = execnet.loads(sent)
    assert arrived["longrepr"] == text.replace(_FIRST, _ESCAPED_FIRST)
    assert report.longrepr == arrived["longrepr"]
    assert _FIRST not in arrived["longrepr"]


@pytest.mark.parametrize("kind", ["none", "text", "path-line-reason", "traceback"])
def test_a_report_with_no_lone_surrogate_is_left_exactly_as_it_is(kind):
    longrepr = _longrepr(kind, "cannot read name-" + _ACCENT + _EMOJI)
    sections = [("Captured stdout call", "output"), ("Captured log call", _ACCENT)]
    report = _report(longrepr, sections=sections)
    before = report.__dict__.copy()
    assert guard_report(report) is report
    assert set(report.__dict__) == set(before)
    assert all(report.__dict__[name] is before[name] for name in before)
    assert type(report.longrepr) is type(before["longrepr"])
    assert isinstance(_sent(report), bytes)


def test_only_the_section_holding_a_lone_surrogate_is_escaped():
    output = ("Captured stdout call", "plain output")
    log = ("Captured log call", "WARNING name-" + _BYTE_80 + " was refused")
    errors = ("Captured stderr call", "caf" + _ACCENT)
    longrepr = "E   assert False"
    report = _report(longrepr, sections=[output, log, errors])
    with pytest.raises(execnet.DumpError):
        _sent(report)

    assert guard_report(report) is report
    wanted = "WARNING name-" + _ESCAPED_BYTE_80 + " was refused"
    assert report.sections == [output, ("Captured log call", wanted), errors]
    assert report.sections[0] is output
    assert report.sections[2] is errors
    assert report.longrepr is longrepr
    assert isinstance(_sent(report), bytes)


def test_the_reason_of_a_path_line_reason_tuple_is_escaped():
    longrepr = _longrepr("path-line-reason", "name-" + _FIRST)
    report = _report(longrepr, outcome="skipped")
    with pytest.raises(execnet.DumpError):
        _sent(report)

    assert guard_report(report) is report
    assert isinstance(report.longrepr, tuple)
    assert len(report.longrepr) == 3
    assert report.longrepr == (_TEST_FILE, 12, "Skipped: name-" + _ESCAPED_FIRST)
    assert report.outcome == "skipped"
    assert execnet.loads(_sent(report))["longrepr"] == report.longrepr


@pytest.mark.parametrize("kind", ["text", "path-line-reason", "traceback"])
def test_outcome_location_and_the_other_fields_are_never_assigned(kind):
    sections = [("Captured log call", _FIRST)]
    report = _report(_longrepr(kind, "name-" + _FIRST), sections=sections)
    before = {name: getattr(report, name) for name in _NEVER_ASSIGNED}
    assert guard_report(report) is report
    assert all(getattr(report, name) is before[name] for name in _NEVER_ASSIGNED)


# The wrapper in the conftest.


def test_the_conftest_imported_here_is_the_one_beside_this_directory():
    assert _DATA_LOSS_DIRECTORY.samefile(Path(__file__).parents[1])


@pytest.mark.parametrize(
    "parts, guarded",
    [
        pytest.param(("environment", "test_x.py"), True, id="environment"),
        pytest.param(("test_x.py",), True, id="directly-below"),
        pytest.param(("scanner_outputs", "test_x.py"), False, id="scanner-outputs"),
        pytest.param(
            ("scanner_outputs", "deeper", "test_x.py"),
            False,
            id="below-scanner-outputs",
        ),
        pytest.param(
            ("scanner_outputs_extra", "test_x.py"),
            True,
            id="a-name-that-starts-alike",
        ),
    ],
)
def test_a_test_under_scanner_outputs_is_not_guarded_and_any_other_is(parts, guarded):
    report = _report("E   name-" + _FIRST)
    item_path = _DATA_LOSS_DIRECTORY.joinpath(*parts)
    assert _through_the_wrapper(item_path, report) is report
    assert report.longrepr == "E   name-" + (_ESCAPED_FIRST if guarded else _FIRST)


def test_a_path_outside_this_directory_is_not_guarded_whatever_its_name():
    lookalike = _DATA_LOSS_DIRECTORY.with_name(_DATA_LOSS_DIRECTORY.name + "_other")
    for item_path in (lookalike / "test_x.py", _DATA_LOSS_DIRECTORY.parent / "x.py"):
        report = _report("E   name-" + _FIRST)
        assert _through_the_wrapper(item_path, report) is report
        assert report.longrepr == "E   name-" + _FIRST


def test_a_clean_report_goes_through_the_wrapper_untouched():
    longrepr = _longrepr("traceback", "cannot read name-" + _ACCENT)
    report = _report(longrepr)
    item_path = _DATA_LOSS_DIRECTORY / "environment" / "test_x.py"
    assert _through_the_wrapper(item_path, report) is report
    assert report.longrepr is longrepr


class _BuildsAReport:
    """Stands for pytest's own implementation of the hook, which builds the report."""

    @pytest.hookimpl
    def pytest_runtest_makereport(self, item):
        return _report("E   assert False")


class _AddsASectionOnTheWayOut:
    """Stands for a wrapper registered after the conftest's: it changes the report
    once the wrappers inside it are done."""

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_makereport(self, item):
        report = yield
        report.sections = [*report.sections, ("Captured log call", "name-" + _FIRST)]
        return report


def test_the_wrapper_sits_outside_a_wrapper_registered_after_it():
    manager = pluggy.PluginManager("pytest")
    manager.add_hookspecs(hook_specs)
    manager.register(data_loss_conftest)
    manager.register(_BuildsAReport())
    manager.register(_AddsASectionOnTheWayOut())
    item = SimpleNamespace(path=_DATA_LOSS_DIRECTORY / "environment" / "test_x.py")
    report = manager.hook.pytest_runtest_makereport(item=item, call=None)
    assert report.sections == [("Captured log call", "name-" + _ESCAPED_FIRST)]
