"""Failure reports that pytest-xdist can send: lone surrogates written as escapes.

A pytest-xdist worker sends each report to its controller through execnet, which
encodes every str as strict UTF-8, and a code point in U+D800-U+DFFF has no UTF-8
encoding. A file name read with the surrogateescape handler holds one when the name
is not UTF-8, and a message that prints the name carries it into the report. The
send then raises, pytest reports an internal error, and the results the worker had
not sent yet are lost.

guard_report makes such a report sendable. tests/unit/data_loss/conftest.py applies
it to the reports of the tests under that directory, scanner_outputs/ aside. Import
by dotted path:

    from tests.unit.data_loss.dl_kit.dl_report_guard import guard_report
"""

from typing import Any


def escape_lone_surrogates(text: str) -> str:
    """*text* with each code point in U+D800-U+DFFF written as its backslash escape.

    Every other character is left as it is. *text* itself comes back when it encodes
    as UTF-8, so a clean text is never copied. The escape cannot be undone: text that
    already spells an escape reads the same as one this function wrote.
    """
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace").decode("utf-8")
    return text


def guard_report(report: Any) -> Any:
    """*report*, with a lone surrogate in its failure text or its sections escaped.

    A report whose failure text and section contents all encode as UTF-8 comes back
    untouched: the same object, with no attribute assigned. Any other report is
    changed in place and returned, and only these two attributes change:

    - ``longrepr``, when its text holds a lone surrogate. A str is escaped. A tuple
      (a skipped test's path, line and reason) keeps its shape, each str in it
      escaped. Any other longrepr, a traceback, becomes its text (``longreprtext``),
      escaped.
    - ``sections``, when a section's content holds one: a new list in which that
      content is escaped and every other section is the same tuple as before.

    Outcome, nodeid, location, duration, keywords and user_properties are never
    assigned.
    """
    longrepr = report.longrepr
    escaped_longrepr = longrepr
    if isinstance(longrepr, str):
        escaped_longrepr = escape_lone_surrogates(longrepr)
    elif isinstance(longrepr, tuple):
        parts = tuple(
            escape_lone_surrogates(part) if isinstance(part, str) else part
            for part in longrepr
        )
        if any(new is not old for new, old in zip(parts, longrepr)):
            escaped_longrepr = parts
    elif longrepr is not None:
        # A traceback is judged by the text pytest prints for it, and replaced by it.
        text = report.longreprtext
        escaped_text = escape_lone_surrogates(text)
        if escaped_text is not text:
            escaped_longrepr = escaped_text
    if escaped_longrepr is not longrepr:
        report.longrepr = escaped_longrepr

    rewritten = []
    for section in report.sections:
        heading, content = section
        fixed = content
        if isinstance(content, str):
            fixed = escape_lone_surrogates(content)
        rewritten.append(section if fixed is content else (heading, fixed))
    if any(new is not old for new, old in zip(rewritten, report.sections)):
        report.sections = rewritten
    return report
