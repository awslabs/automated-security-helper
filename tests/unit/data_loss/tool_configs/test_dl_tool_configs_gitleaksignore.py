"""gitleaksignore_candidates: one bad line must not drop the other fingerprints."""

import os
import sys

import pytest

from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    gitleaks_scanner,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.gitleaks_scanner import (
    gitleaksignore_candidates,
)
from tests.unit.data_loss.dl_kit.dl_mutations import UNDECODABLE_UTF8

pytestmark = [pytest.mark.unit]

_LINES = [
    b"app/a.py:generic-api-key:3",
    b"app/b.py:generic-api-key:7",
    b"app/c.py:generic-api-key:9",
]
_NAMES = ["app/a.py", "app/b.py", "app/c.py"]


def _data(lines) -> bytes:
    return b"\n".join(lines) + b"\n"


def test_control_the_three_names_are_read():
    assert gitleaksignore_candidates(_data(_LINES)) == (_NAMES, 0)


def test_a_line_with_two_parts_hides_nothing_and_the_rest_stay():
    lines = [_LINES[0], b"app/b.py:7", _LINES[2]]
    assert gitleaksignore_candidates(_data(lines)) == (["app/a.py", "app/c.py"], 0)


def test_a_blank_line_is_skipped():
    lines = [_LINES[0], b"", _LINES[2]]
    assert gitleaksignore_candidates(_data(lines)) == (["app/a.py", "app/c.py"], 0)


def test_a_comment_line_is_skipped():
    lines = [_LINES[0], b"# a note", _LINES[2]]
    assert gitleaksignore_candidates(_data(lines)) == (["app/a.py", "app/c.py"], 0)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file names")
def test_a_name_that_is_not_utf8_maps_back_to_the_same_bytes():
    bad = b"app/" + UNDECODABLE_UTF8 + b".py:generic-api-key:7"
    files, unread = gitleaksignore_candidates(_data([_LINES[0], bad, _LINES[2]]))
    assert unread == 0 and len(files) == 3
    assert os.fsencode(files[1]) == b"app/" + UNDECODABLE_UTF8 + b".py"


def test_a_repeated_name_is_one_candidate():
    lines = [_LINES[0], b"app/a.py:other-rule:5", _LINES[2]]
    assert gitleaksignore_candidates(_data(lines)) == (["app/a.py", "app/c.py"], 0)


def test_a_missing_final_newline_still_reads_the_last_line():
    assert gitleaksignore_candidates(b"\n".join(_LINES)) == (_NAMES, 0)


def test_a_line_at_the_scan_token_limit_ends_the_read():
    long_line = b"x" * gitleaks_scanner._MAX_SCAN_TOKEN
    lines = [_LINES[0], long_line, _LINES[2]]
    assert gitleaksignore_candidates(_data(lines)) == (["app/a.py"], 0)


def test_candidates_past_the_cap_are_counted_as_unread(monkeypatch):
    monkeypatch.setattr(gitleaks_scanner, "MAX_IGNORE_CANDIDATES", 2)
    files, unread = gitleaksignore_candidates(_data(_LINES))
    assert files == ["app/a.py", "app/b.py"]
    assert unread > 0
