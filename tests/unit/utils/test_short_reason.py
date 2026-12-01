# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What a report may show as the reason a scanner failed.

One check, in ``utils/short_reason.py``, read by the type that records a reason
(``core/exceptions.py``) and by the reports that show one: a sentence that is
one printable line, not blank, at most 200 characters and with no local path.
"""

import pytest

from automated_security_helper.utils.short_reason import (
    SHORT_REASON_LIMIT,
    is_short_reason,
    names_a_local_path,
    short_error_reason,
)

pytestmark = pytest.mark.unit


class TestWhatIsAShortReason:
    @pytest.mark.parametrize(
        "text",
        [
            "its tool exited with code 2, which this scanner does not accept",
            "it could not be constructed (ValueError)",
            "no rule was evaluated against 3 of its 7 targets",
            "its --exclude patterns left out all 12 files it found",
            "a" * SHORT_REASON_LIMIT,
            "its config_file option names a file that does not exist",
            "the https://example.test/x address is not reachable",
            "a path-like and/or word is not a path",
            "its shards (1/2), [and/or], `x/y` and a,b/c are not paths",
        ],
    )
    def test_a_plain_sentence_is_one(self, text):
        assert is_short_reason(text)

    @pytest.mark.parametrize(
        "text, why",
        [
            ("", "empty"),
            ("   ", "blank"),
            ("a" * (SHORT_REASON_LIMIT + 1), "over the limit"),
            ("two\nlines", "a line break"),
            ("carriage\rreturn", "a carriage return"),
            ("tab\tseparated", "a tab"),
            ("bell\x07", "a control character"),
            ("escape \x1b[31m", "an escape sequence"),
            ("line\u2028separator", "a Unicode line separator"),
            ("lone \udc80 surrogate", "a lone surrogate"),
            ("could not read /etc/hosts", "a POSIX absolute path"),
            ("/etc/hosts could not be read", "a path at the start"),
            ("could not read ~/scan", "a home-relative path"),
            ("could not read C:\\scan\\out", "a drive path"),
            ("could not read C:/scan/out", "a drive path with slashes"),
            ("could not read \\\\host\\share", "a UNC path"),
            ("config_file='/tmp/x'", "a path after a quote"),
            ("config_file=/tmp/x", "a path after an equals sign"),
            ("could not read (/home/me/.ash/x)", "a path in parentheses"),
            ("could not read `/home/me/x`", "a path in backticks"),
            ("at [/etc/x]", "a path in brackets"),
            ("<~/x>", "a home path in angle brackets"),
            ("files=a,/etc/x", "a path after a comma"),
            ("could not read (C:\\Users\\me\\x)", "a drive path in parentheses"),
        ],
    )
    def test_text_that_is_not_fit_to_show_is_refused(self, text, why):
        assert not is_short_reason(text), why

    @pytest.mark.parametrize("value", [None, 7, b"bytes", ["a"], {"a": "b"}])
    def test_only_a_string_is_one(self, value):
        assert not is_short_reason(value)

    def test_a_sentence_at_the_limit_is_kept_and_one_over_is_not(self):
        assert is_short_reason("y" * SHORT_REASON_LIMIT)
        assert not is_short_reason("y" * (SHORT_REASON_LIMIT + 1))


class TestWhatLooksLikeALocalPath:
    @pytest.mark.parametrize(
        "text",
        [
            "/etc/x",
            "see /etc/x",
            "'/etc/x'",
            '"/etc/x"',
            "dir=/etc/x",
            "~/x",
            "see ~/x",
            "C:\\x",
            "d:/x",
            "\\\\h\\s",
            "(/etc/x)",
            "`/etc/x`",
            "[/etc/x]",
            "<~/x>",
            "a,/etc/x",
            "(C:\\x)",
        ],
    )
    def test_a_path_is_found(self, text):
        assert names_a_local_path(text)

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "its tool exited with code 2",
            "and/or",
            "a/b",
            "https://example.test",
            "https://example.test/x",
            "tilde ~ alone",
            "C: is not a path",
            "(1/2)",
            "[and/or]",
            "`x/y`",
            "a,b/c",
        ],
    )
    def test_a_word_with_a_slash_inside_is_not_a_path(self, text):
        assert not names_a_local_path(text)


class TestAFileUriIsAPath:
    """``file:///home/me/x``, ``file:/etc/x`` and ``file:///C:/x`` name a local path
    whose every start follows a colon or a slash, so the leading-character rule that
    lets ``https://...`` through let them through as well. So do ``file:~/notes`` and
    the same scheme behind the ``+`` of a version-control URL
    (``git+file:///home/me/x``)."""

    FORMS = [
        "file:///home/me/x",
        "file:/etc/x",
        "file:///C:/Users/me/x",
        "file:C:/x",
        "FILE:///home/me/x",
        "file:\\\\host\\share",
        "git+file:///home/me/x",
        "file:~/notes",
    ]

    @pytest.mark.parametrize("uri", FORMS)
    def test_the_uri_alone_is_refused(self, uri):
        assert names_a_local_path(uri)
        assert not is_short_reason(uri)

    @pytest.mark.parametrize("uri", FORMS)
    def test_the_uri_after_a_verb_is_refused(self, uri):
        sentence = f"could not read {uri}"
        assert names_a_local_path(sentence)
        assert not is_short_reason(sentence)

    @pytest.mark.parametrize("uri", FORMS)
    def test_a_scan_phase_error_holding_the_uri_has_no_first_sentence(self, uri):
        prefix = "Failed to execute x scanner on source: "
        assert short_error_reason(prefix + f"could not read {uri}") is None
        assert (
            short_error_reason(prefix + f"x scan failed: could not read {uri}") is None
        )

    @pytest.mark.parametrize(
        "text",
        [
            "https://example.com/x",
            "see https://example.com/x?a=file",
            "the profile:/x word is not the scheme",
            "its file: option names no file",
            "its file:name option is not a path",
            "a.file://x is not the scheme either",
        ],
    )
    def test_a_web_address_and_a_word_ending_in_file_still_pass(self, text):
        assert not names_a_local_path(text)
        assert is_short_reason(text)

    def test_a_web_address_still_gives_a_first_sentence(self):
        prefix = "Failed to execute x scanner on source: "
        assert short_error_reason(prefix + "could not fetch https://example.com/x") == (
            "could not fetch https://example.com/x"
        )


def test_the_reporter_uses_the_same_limit_and_check():
    """The first-sentence parse the reports used before reasons were recorded reads
    the limit and path check kept here."""
    from automated_security_helper.plugin_modules.ash_builtin.reporters import (
        report_content_emitter,
    )

    assert report_content_emitter.SHORT_ERROR_REASON_LIMIT == SHORT_REASON_LIMIT
    prefix = "Failed to execute x scanner on source: "
    assert report_content_emitter.short_error_reason(prefix + "read /etc/hosts") is None
    assert report_content_emitter.short_error_reason(prefix + "read nothing") == (
        "read nothing"
    )


def test_the_first_sentence_reading_is_one_function_whoever_reads_it():
    """The unified metrics read the first sentence of an error too, to know whether
    one is there to show, and ``core`` cannot import a report plugin: the reading
    lives here, the metrics and the reporter both read this one, and the reporter
    still has it under the name it was written with."""
    from automated_security_helper.core import unified_metrics
    from automated_security_helper.plugin_modules.ash_builtin.reporters import (
        report_content_emitter,
    )
    from automated_security_helper.utils import short_reason

    assert report_content_emitter.short_error_reason is short_reason.short_error_reason
    assert unified_metrics.short_error_reason is short_reason.short_error_reason


@pytest.mark.parametrize(
    "sentence, why",
    [
        ("line one\nline two", "a line break inside the first sentence"),
        ("line one\r\nline two", "a carriage return and a line break"),
        ("tab\tseparated", "a tab"),
        ("escape \x1b[31m red", "an escape sequence"),
        ("line" + chr(0x2028) + "separator", "a Unicode line separator"),
    ],
)
def test_the_reporter_applies_the_printable_line_rule_too(sentence, why):
    """The first sentence of an error is held to the whole check, not to its length
    and its path rule alone: ``_SENTENCE_END`` does not end a sentence at a bare line
    break, so a two-line text was returned whole and could break a Markdown table."""
    from automated_security_helper.plugin_modules.ash_builtin.reporters import (
        report_content_emitter,
    )

    prefix = "Failed to execute x scanner on source: "

    assert report_content_emitter.short_error_reason(prefix + sentence) is None, why
