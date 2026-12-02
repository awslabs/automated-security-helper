# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""error_text's chain walk, its own robustness, and its escape-code removal.

Three readings of utils/error_text.py went wrong. An exception group's members
were not part of the chain, so a ValidationError inside one was printed by
traceback_text and log_unexpected_error with its refused inputs. An error whose
own ``__str__`` raises made error_text raise, replacing the error being
reported. And escape codes were removed in a single pass, so removing an inner
sequence could join the bytes around it into a complete sequence that stayed in
the text saved to results and reports.
"""

from __future__ import annotations

import logging
import sys
from unittest.mock import MagicMock

import pytest
from pydantic import BaseModel

from automated_security_helper.utils import error_text as error_text_module
from automated_security_helper.utils.error_text import (
    ESCAPE_CODES,
    error_text,
    log_unexpected_error,
    os_error_without_named_file,
    own_error_text,
    redact_then_split,
    shown_tool_stderr,
    traceback_text,
    validation_errors_in,
)

pytestmark = pytest.mark.unit

ESC = chr(0x1B)
#: A refused input that no text printed about the error may hold. A
#: placeholder, not a credential.
REFUSED = "placeholder-refused-input"


class _Counted(BaseModel):
    count: int


def _validation_error():
    with pytest.raises(Exception) as caught:
        _Counted(count=REFUSED)
    return caught.value


@pytest.mark.skipif(sys.version_info < (3, 11), reason="exception groups")
def test_a_validation_error_inside_a_group_is_found_and_described():
    inner = _validation_error()
    group = ExceptionGroup("several things failed", [ValueError("x"), inner])  # noqa: F821

    assert inner in validation_errors_in(group)
    assert REFUSED not in traceback_text(group)
    assert REFUSED not in error_text(group)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="exception groups")
def test_an_unexpected_group_is_logged_without_its_members_inputs():
    inner = _validation_error()
    group = ExceptionGroup("several things failed", [inner])  # noqa: F821
    logger = MagicMock()

    log_unexpected_error(logger, group)

    # The control: both lines were logged, so the loop below has calls to read.
    assert logger.error.called and logger.debug.called
    # Every call on the logger, whatever method it used, not only error and debug.
    for call in logger.mock_calls:
        assert REFUSED not in str(call), call


@pytest.mark.skipif(sys.version_info < (3, 11), reason="exception groups")
def test_a_validation_error_member_is_described_after_the_groups_own_text():
    inner = _validation_error()
    group = ExceptionGroup("several things failed", [ValueError("x"), inner])  # noqa: F821

    text = error_text(group)

    # A group's own text counts its members and names none.
    assert text.startswith("several things failed (2 sub-exceptions)"), text
    assert "1 validation error for _Counted" in text, text
    assert "count" in text and REFUSED not in text, text


@pytest.mark.skipif(sys.version_info < (3, 11), reason="exception groups")
def test_a_member_the_groups_own_text_quotes_is_described_once():
    inner = _validation_error()

    class _QuotingGroup(ExceptionGroup):  # noqa: F821
        def __str__(self) -> str:
            return f"failed: {inner}"

    text = error_text(_QuotingGroup("several things failed", [inner]))

    assert text.count("1 validation error for _Counted") == 1, text
    assert REFUSED not in text, text


def test_a_validation_error_that_is_a_cause_is_not_added_to_an_unrelated_text():
    inner = _validation_error()
    try:
        try:
            raise inner
        except Exception as e:
            raise RuntimeError("the run could not continue") from e
    except RuntimeError as caught:
        error = caught

    assert error_text(error) == "the run could not continue"


@pytest.mark.skipif(sys.version_info < (3, 11), reason="exception groups")
def test_an_unexpected_groups_debug_line_holds_its_members_frames():
    inner = _validation_error()
    group = ExceptionGroup("several things failed", [inner])  # noqa: F821
    logger = MagicMock()

    log_unexpected_error(logger, group)

    (frames,), _ = logger.debug.call_args
    assert "ValidationError, a member of the group:" in frames, frames
    assert "_validation_error" in frames, frames
    assert REFUSED not in frames, frames


class _Unrenderable(RuntimeError):
    def __str__(self) -> str:
        raise ValueError("no text for this error")


def test_an_error_whose_text_cannot_be_rendered_is_still_reported():
    error = _Unrenderable()

    text = error_text(error)

    assert "_Unrenderable" in text
    assert "could not be rendered" in text


def test_an_os_error_whose_text_cannot_be_rendered_is_still_reported():
    # Red before the fix: an OSError keeps Python's own text, which renders its
    # argument, so this one's text cannot be made. error_text named it by its type,
    # then rendered it a second time, to name its files as given, with no guard, and
    # raised what the argument's __str__ raised; so did traceback_text.
    error = OSError(_Unrenderable())
    try:
        try:
            raise error
        except OSError:
            raise RuntimeError("the record could not be removed")
    except RuntimeError as caught:
        wrapper = caught

    assert error_text(error) == "<OSError: its message could not be rendered>"
    # Raised while the OSError was handled, so the OSError is in its chain.
    assert error_text(wrapper) == "the record could not be removed"
    shown = traceback_text(error)
    assert shown.startswith("Traceback (most recent call last):"), shown
    assert "OSError" in shown, shown


def test_an_unexpected_unrenderable_error_is_logged_as_text():
    error = _Unrenderable()
    logger = MagicMock()

    log_unexpected_error(logger, error, context="Error in a tool")

    (message,), _kwargs = logger.error.call_args
    assert isinstance(message, str)
    assert message.startswith("Error in a tool: <_Unrenderable")
    # The record's own formatting renders what it was given: text, not the error.
    assert logging.LogRecord("ash", 40, "f", 1, message, (), None).getMessage()


def _nested(depth: int) -> str:
    """An inner sequence whose removal joins its neighbors into "ESC [ m", ``depth``
    levels deep: two needs two passes of a remover, three needs three."""
    return (ESC + "[") * (depth - 1) + ESC + "[2K" + "m" * (depth - 1)


DEPTHS = pytest.mark.parametrize("depth", [2, 3, 4])


@DEPTHS
def test_an_escape_code_joined_by_removing_an_inner_one_is_removed_too(depth):
    text = error_text(RuntimeError("a" + _nested(depth) + "b"))

    assert ESCAPE_CODES.search(text) is None, repr(text)
    assert text == "ab"


@DEPTHS
def test_every_remover_reaches_a_fixed_point(depth):
    nested = _nested(depth)
    assert shown_tool_stderr("x" + nested + "y", ()) == "xy"
    assert redact_then_split("x" + nested + "y\nz", ()) == ["xy", "z"]
    try:
        raise RuntimeError("t" + nested + "u")
    except RuntimeError as caught:
        text = traceback_text(caught)
    assert ESCAPE_CODES.search(text) is None, repr(text)


def _a_name_that_cannot_be_rendered(method: str, asked: list) -> str:
    """The file name ``f``, as a str whose own ``method`` (``__str__`` or
    ``__repr__``) raises; each call of it is recorded in ``asked``."""

    class _Name(str):
        __slots__ = ()

    def refuse(self: str) -> str:
        asked.append((method, self))
        raise ValueError(f"no {method} for this name")

    setattr(_Name, method, refuse)
    return _Name("f")


@pytest.mark.parametrize("method", ["__str__", "__repr__"])
def test_a_name_that_cannot_be_rendered_is_not_one_quoted_by_repr(method):
    # Red before the fix: _names_a_file_by_repr, which log_unexpected_error asks
    # how to log an OSError, quoted the error's file names with no guard (the
    # name's repr, then through _quoted_as_given its own text), so a name whose
    # __str__ or __repr__ raises made it raise that. It is called directly:
    # log_unexpected_error renders the error with error_text first, and its pass
    # naming the files as given reads the same names.
    asked: list = []
    name = _a_name_that_cannot_be_rendered(method, asked)
    error = OSError(2, "No such file or directory", name)

    assert error_text_module._names_a_file_by_repr(error) is False
    assert asked == [(method, name)], asked


@pytest.mark.parametrize(
    ("name", "by_repr"),
    [
        pytest.param("f", False, id="a-plain-name"),
        pytest.param("C:\\f", True, id="a-backslash"),
    ],
)
def test_a_name_that_renders_keeps_its_answer(name, by_repr):
    # The control: a name that renders is answered as it was before the guard.
    error = OSError(2, "No such file or directory", name)

    assert error_text_module._names_a_file_by_repr(error) is by_repr


def test_a_message_that_cannot_be_rendered_names_the_os_error_by_its_type():
    # Red before the fix: os_error_without_named_file rendered the error's
    # message with a plain f-string, which calls the message's __str__, so a
    # message whose __str__ raises made it raise that in place of the text that
    # reports the failure.
    asked: list = []

    class _Message(_Unrenderable):
        def __str__(self) -> str:
            asked.append(("__str__", self))
            return super().__str__()

    message = _Message()
    error = OSError(2, message, "f")

    assert os_error_without_named_file(error, "f") == (
        "<FileNotFoundError: its message could not be rendered>"
    )
    assert asked == [("__str__", message)], asked


class _AnOSErrorWithItsOwnText(OSError):
    """An OSError whose own ``__str__`` returns its one argument as it is."""

    def __str__(self) -> str:
        return self.args[0]


def _a_text_of_a_str_subclass(method: str, asked: list, text: str) -> str:
    """*text*, as an instance of a str subclass whose own ``method`` records each
    call in ``asked``: its ``__format__`` gives other words, its ``__str__``
    raises. (``_a_name_that_cannot_be_rendered`` cannot plant ``__format__``,
    which is called with a format spec.)"""

    class _Text(str):
        __slots__ = ()

    def other_words(self: str, spec: str) -> str:
        asked.append(method)
        return "other words"

    def refuse(self: str) -> str:
        asked.append(method)
        raise ValueError(f"a planted {method}")

    setattr(_Text, method, other_words if method == "__format__" else refuse)
    return _Text(text)


def _a_text_whose_format_raises(asked: list, text: str) -> str:
    """*text*, as an instance of a str subclass whose own ``__format__`` records
    its call in ``asked`` and raises; its ``__str__`` is ``str``'s."""

    class _Text(str):
        __slots__ = ()

        def __format__(self, spec: str) -> str:
            asked.append("__format__")
            raise ValueError("a planted __format__")

    return _Text(text)


@pytest.mark.parametrize(
    "plant",
    [
        pytest.param(None, id="an-exact-str"),
        pytest.param("__format__", id="a-subclass-whose-format-says-other-words"),
        pytest.param("__format__ raises", id="a-subclass-whose-format-raises"),
    ],
)
def test_a_message_is_rendered_as_str_renders_it(plant):
    # Red before the fix: os_error_without_named_file formatted the message in
    # an f-string, which formats a str subclass through its own __format__. So
    # the text said that method's words, or, when it raised, named the error by
    # its type, though str() renders the message.
    asked: list = []
    message = "No such file or directory"
    if plant == "__format__":
        message = _a_text_of_a_str_subclass(plant, asked, message)
    elif plant is not None:
        message = _a_text_whose_format_raises(asked, message)
    error = OSError(2, message, "a")

    assert os_error_without_named_file(error, "a") == (
        "[Errno 2] No such file or directory"
    )
    assert asked == [], asked


@pytest.mark.parametrize(
    "plant",
    [
        pytest.param(None, id="an-exact-str"),
        pytest.param("__format__", id="a-subclass-whose-format-says-other-words"),
        pytest.param("__format__ raises", id="a-subclass-whose-format-raises"),
        pytest.param("__str__", id="a-subclass-whose-str-raises"),
        pytest.param("__repr__", id="a-subclass-whose-repr-raises"),
    ],
)
def test_a_second_file_is_quoted_from_its_characters(plant):
    # Red before the fix: the second file's name was quoted with repr, which
    # calls a str subclass's own __repr__, and in an f-string, which formats
    # one through its own __format__ (str.__format__ with an empty spec calls
    # its own __str__). So the text said other words, or left the name out
    # when one of those raised, though its characters could be quoted as given.
    asked: list = []
    name = "f"
    if plant == "__format__":
        name = _a_text_of_a_str_subclass(plant, asked, name)
    elif plant == "__format__ raises":
        name = _a_text_whose_format_raises(asked, name)
    elif plant is not None:
        name = _a_name_that_cannot_be_rendered(plant, asked)
    error = OSError(2, "No such file or directory", "a")
    error.filename2 = name

    assert os_error_without_named_file(error, "a") == (
        "[Errno 2] No such file or directory -> 'f'"
    )
    assert asked == [], asked


def test_a_second_file_whose_path_cannot_be_decoded_is_left_out():
    # The control the fix keeps: a second file whose path cannot be decoded
    # (its __fspath__ raises) is left out, and the text still reports the
    # failure.
    asked: list = []

    class _Path:
        def __fspath__(self) -> str:
            asked.append("__fspath__")
            raise ValueError("no path for this name")

    error = OSError(2, "No such file or directory", "a")
    error.filename2 = _Path()

    assert os_error_without_named_file(error, "a") == (
        "[Errno 2] No such file or directory"
    )
    assert asked == ["__fspath__"], asked


@pytest.mark.parametrize(
    "method",
    [
        pytest.param(None, id="an-exact-str"),
        pytest.param("__format__", id="a-subclass-whose-format-says-other-words"),
        pytest.param("__str__", id="a-subclass-whose-str-raises"),
    ],
)
def test_own_error_text_is_an_exact_str_of_the_errors_characters(method):
    # Red before the fix: own_error_text returned what the error's __str__
    # returned, here an instance of a str subclass. An f-string formats a str
    # subclass through its own __format__, and str.__format__ with an empty spec
    # calls its own __str__ (an exact str is used as is), so a handler's line
    # said other words or raised, where a plain {e} gave the characters:
    # object.__format__ returns what __str__ returned, and the f-string joins
    # its characters.
    asked: list = []
    text = "held open"
    if method is not None:
        text = _a_text_of_a_str_subclass(method, asked, text)

    own = own_error_text(_AnOSErrorWithItsOwnText(text))

    assert type(own) is str, type(own)
    assert f"{own}; it is left in place" == "held open; it is left in place"
    assert asked == [], asked


OWN_TEXTS = pytest.mark.parametrize(
    "method",
    [
        pytest.param(None, id="an-exact-str"),
        pytest.param("__format__", id="a-subclass-whose-format-says-other-words"),
        pytest.param("__str__", id="a-subclass-whose-str-raises"),
    ],
)


def _an_error_whose_text_is(method: str | None, asked: list) -> OSError:
    """An OSError whose own ``__str__`` returns ``held open``: an exact str when
    ``method`` is None, else the str subclass ``_a_text_of_a_str_subclass``
    plants ``method`` on."""
    text = "held open"
    if method is not None:
        text = _a_text_of_a_str_subclass(method, asked, text)
    return _AnOSErrorWithItsOwnText(text)


@OWN_TEXTS
def test_error_text_is_an_exact_str_of_the_errors_characters(method):
    # Red before the fix: error_text gave back what the error's __str__
    # returned (_own_text kept it, and _described returns it when nothing in it
    # is rewritten), here an instance of a str subclass. An f-string formats a
    # str subclass through its own __format__, and str.__format__ with an empty
    # spec calls its own __str__, so a message built around the text said other
    # words or raised.
    asked: list = []

    shown = error_text(_an_error_whose_text_is(method, asked))

    assert type(shown) is str, type(shown)
    assert f"{shown}; it is left in place" == "held open; it is left in place"
    assert asked == [], asked


@OWN_TEXTS
def test_a_text_delegated_for_an_error_naming_no_file_is_an_exact_str(method):
    # Red before the fix: for an error that names no file (its filename is
    # None), os_error_without_named_file returns error_text(e), which gave back
    # what the error's __str__ returned, a str subclass here, for the caller's
    # f-string to format through the subclass's own methods.
    asked: list = []

    shown = os_error_without_named_file(_an_error_whose_text_is(method, asked), "f")

    assert type(shown) is str, type(shown)
    assert f"could not read f: {shown}" == "could not read f: held open"
    assert asked == [], asked


@OWN_TEXTS
def test_a_text_delegated_for_an_error_naming_another_file_is_an_exact_str(method):
    # Red before the fix: for an error that names another file,
    # os_error_without_named_file returns error_text(e), which gave back what
    # the error's __str__ returned, a str subclass here, for the caller's
    # f-string to format through the subclass's own methods.
    asked: list = []
    error = _an_error_whose_text_is(method, asked)
    error.strerror = "No such file or directory"
    error.filename = "other"

    shown = os_error_without_named_file(error, "f")

    assert type(shown) is str, type(shown)
    assert f"could not read f: {shown}" == "could not read f: held open"
    assert asked == [], asked


@OWN_TEXTS
def test_log_unexpected_error_logs_the_characters_after_its_context(method):
    # Red before the fix: log_unexpected_error put error_text's result after the
    # context in an f-string, and error_text gave back what the error's __str__
    # returned, a str subclass here, so the f-string called the subclass's own
    # __format__ (other words) or, through str.__format__, its own __str__ (a
    # raise out of log_unexpected_error).
    asked: list = []
    logger = MagicMock()

    log_unexpected_error(
        logger, _an_error_whose_text_is(method, asked), context="Error in a tool"
    )

    (message,), _kwargs = logger.error.call_args
    assert message == "Error in a tool: held open", message
    assert asked == [], asked


@OWN_TEXTS
def test_traceback_text_falls_back_to_the_errors_characters(monkeypatch, method):
    # Red before the fix: when traceback.format_exception fails, traceback_text
    # builds the error's line with an f-string around _described, which gave
    # back what the error's __str__ returned, a str subclass here; so the line
    # said other words, or traceback_text raised inside its fallback.
    asked: list = []
    stub = MagicMock(wraps=error_text_module.traceback)
    stub.format_exception.side_effect = RuntimeError("no traceback for this error")
    monkeypatch.setattr(error_text_module, "traceback", stub)

    text = traceback_text(_an_error_whose_text_is(method, asked))

    assert text == (
        "Traceback (most recent call last):\n_AnOSErrorWithItsOwnText: held open\n"
    )
    assert asked == [], asked
