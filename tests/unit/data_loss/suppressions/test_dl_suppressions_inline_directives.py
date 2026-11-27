"""Inline suppression directives that do nothing are named, and the others still apply."""

import os

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.utils import suppression_matcher
from automated_security_helper.utils.sarif_utils import apply_suppressions_to_sarif
from automated_security_helper.utils.suppression_matcher import (
    find_inline_suppressions,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    oversized_text,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.suppressions.dl_suppressions_fixtures import (
    forget_warnings_already_said,
    sarif_report,
)

pytestmark = pytest.mark.unit

A_PY = (
    "import subprocess\n"
    "subprocess.run(cmd, shell=True)  # ash-ignore: B602 constant command\n"
)
B_PY = "def check(value):\n    assert value  # ash-ignore: B101 test-only check\n"
C_PY = "# ash-ignore-next-line: B603 fixed argument list\nsubprocess.run(['ls'])\n"


@pytest.fixture(autouse=True)
def _fresh_warning_state():
    # Each test is told afresh: nothing the process has said already is kept.
    forget_warnings_already_said()


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "src").mkdir()
    write_text(tmp_path / "src/a.py", A_PY)
    write_text(tmp_path / "src/b.py", B_PY)
    write_text(tmp_path / "src/c.py", C_PY)
    return tmp_path


def _summary(found):
    return [(s.line_number, s.rule_id) for s in found]


def _context(tree):
    """The context of one scan: its id is new, so it is a scan of its own."""
    (tree / "out").mkdir(exist_ok=True)
    return PluginContext(
        source_dir=tree,
        output_dir=tree / "out",
        config=AshConfig(project_name="dl"),
    )


def _pass(tree, context=None):
    """One suppression pass over the three files: a scan of its own unless the
    context of an earlier pass is handed back."""
    if context is None:
        context = _context(tree)
    report = apply_suppressions_to_sarif(
        sarif_report(
            [("B602", "src/a.py"), ("B101", "src/b.py"), ("B603", "src/c.py")]
        ),
        context,
        exclude_output_dir=False,
    )
    state = {}
    for result in report.runs[0].results or []:
        uri = result.locations[0].physicalLocation.root.artifactLocation.uri
        state[uri] = bool(result.suppressions)
    return state


def _find(tree, name="src/b.py"):
    return find_inline_suppressions(tree / name, scan_root=tree)


def test_control_finds_each_directive(tree, capture):
    assert _summary(_find(tree, "src/a.py")) == [(2, "B602")]
    assert _summary(_find(tree, "src/b.py")) == [(2, "B101")]
    assert _summary(_find(tree, "src/c.py")) == [(2, "B603")]
    assert _pass(tree) == {"src/a.py": True, "src/b.py": True, "src/c.py": True}
    assert_no_ash_warning(capture)


def _rewrite(tree, text):
    write_text(tree / "src/b.py", text)


@pytest.mark.parametrize(
    "directive",
    ["B101,B102", "B1*"],
    ids=["list", "glob"],
)
def test_a_list_or_glob_rule_id_is_named_and_stays_inert(tree, capture, directive):
    _rewrite(
        tree,
        f"def check(value):\n    assert value  # ash-ignore: {directive} test-only check\n",
    )
    assert _summary(_find(tree)) == [(2, directive)]
    assert_ash_warning_naming(capture, "src/b.py", "line 2", "matched exactly")
    state = _pass(tree)
    assert state["src/b.py"] is False
    assert state["src/a.py"] is True
    assert state["src/c.py"] is True


def test_a_directive_with_no_rule_id_is_named(tree, capture):
    _rewrite(tree, "def check(value):\n    assert value  # ash-ignore:\n")
    assert _find(tree) == []
    assert_ash_warning_naming(capture, "src/b.py", "line 2", "names no rule id")


def test_a_directive_with_no_reason_is_valid(tree, capture):
    _rewrite(tree, "def check(value):\n    assert value  # ash-ignore: B101\n")
    found = _find(tree)
    assert _summary(found) == [(2, "B101")]
    assert found[0].reason == "Inline suppression"
    assert_no_ash_warning(capture)


def test_a_misspelled_directive_word_is_named(tree, capture):
    _rewrite(
        tree,
        "# ash-ignore-nextline: B101 test-only check\ndef check(value):\n    assert value\n",
    )
    assert _find(tree) == []
    assert_ash_warning_naming(
        capture, "src/b.py", "line 1", "is not ash-ignore or ash-ignore-next-line"
    )


def test_an_undefined_directive_word_is_named(tree, capture):
    _rewrite(
        tree,
        "def check(value):\n    assert value  # ash-ignore-file: B101 whole file\n",
    )
    assert _find(tree) == []
    assert_ash_warning_naming(
        capture, "src/b.py", "line 2", "is not ash-ignore or ash-ignore-next-line"
    )


def test_a_case_variant_of_the_word_is_applied_quietly(tree, capture):
    _rewrite(
        tree,
        "def check(value):\n    assert value  # ASH-IGNORE: B101 test-only check\n",
    )
    assert _summary(_find(tree)) == [(2, "B101")]
    assert_no_ash_warning(capture)


INLINE_NOT_NEXT_LINE = (
    "only the ash-ignore directive on the line is read, not the "
    "ash-ignore-next-line one"
)
ONE_DIRECTIVE_PER_LINE = "put each directive on its own line"


@pytest.mark.parametrize(
    "line,text",
    [
        pytest.param(
            "value = check(x)  # ash-ignore: B105 fixed  # ash-ignore-next-line: B101 test-only",
            INLINE_NOT_NEXT_LINE,
            id="inline-then-next",
        ),
        pytest.param(
            "value = check(x)  # ash-ignore-next-line: B101 test-only  # ash-ignore: B105 fixed",
            INLINE_NOT_NEXT_LINE,
            id="next-then-inline",
        ),
        pytest.param(
            "value = check(x)  # ash-ignore: B105 fixed  # ash-ignore: B101 test-only",
            "only the first ash-ignore directive on the line is read, not the other",
            id="two-inline",
        ),
    ],
)
def test_a_second_directive_on_a_line_is_named(tree, capture, line, text):
    _rewrite(tree, f"{line}\nassert value\n")
    found = _find(tree)
    assert _summary(found) == [(1, "B105")]
    record = assert_ash_warning_naming(
        capture, "src/b.py", "line 1", text, ONE_DIRECTIVE_PER_LINE
    )
    # Fixed words only: the line's rule ids and reasons are not repeated, and
    # the directive that is not read is not called the second one, which in the
    # next-then-inline shape is the one that is read.
    said = record.getMessage().split("is not applied: ", 1)[1]
    assert "second" not in said
    for written in ("B101", "B105", "test-only", "fixed"):
        assert written not in said
    # Fail closed: the directive that is not read does not apply, so the finding
    # on the line it covers stays visible.
    assert _pass(tree)["src/b.py"] is False


@pytest.mark.parametrize(
    "line,applied,text",
    [
        pytest.param(
            "value = check(x)  // ash-ignore: B101 slash  # ash-ignore: B105 hash",
            (1, "B105"),
            "only one ash-ignore directive on the line is read (a # directive is "
            "read before a // one), not the other",
            id="slash-then-hash",
        ),
        pytest.param(
            "value = check(x)  # ash-ignore-next-line: B101 one  # ash-ignore-next-line: B105 two",
            (2, "B101"),
            "only the first ash-ignore-next-line directive on the line is read, "
            "not the other",
            id="two-next-line",
        ),
        pytest.param(
            "value = check(x)  # ash-ignore: B105 a  # ash-ignore: B101 b  # ash-ignore-next-line: B102 c",
            (1, "B105"),
            "only the first ash-ignore directive on the line is read, not the others",
            id="three-directives",
        ),
    ],
)
def test_the_directive_that_is_read_is_named_in_every_shape(
    tree, capture, line, applied, text
):
    _rewrite(tree, f"{line}\nassert value\n")
    assert _summary(_find(tree)) == [applied]
    assert_ash_warning_naming(capture, "src/b.py", "line 1", text)


@pytest.mark.parametrize(
    "line",
    [
        "    assert value  # ash-ignore : B101 test-only check",
        "    assert value  # ash-ignore\t: B101 test-only check",
        "    assert value  // ash-ignore : B101 test-only check",
        "    assert value  # ash-ignore-next-line : B101 test-only check",
    ],
    ids=["blank", "tab", "slash", "next-line"],
)
def test_a_blank_before_the_colon_is_named_and_stays_inert(tree, capture, line):
    _rewrite(tree, f"def check(value):\n{line}\n")
    assert _find(tree) == []
    assert_ash_warning_naming(capture, "src/b.py", "line 2", "blank before the colon")
    assert _pass(tree)["src/b.py"] is False


@pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="a file with no permission bits is unreadable only to a non-root user",
)
def test_an_existing_file_that_cannot_be_read_is_named(tree, capture):
    path = tree / "src/b.py"
    os.chmod(path, 0)
    try:
        assert _find(tree) == []
    finally:
        os.chmod(path, 0o644)
    assert_ash_warning_naming(capture, "src/b.py", "not applied")


def test_a_directive_in_a_string_literal_draws_nothing(tree, capture):
    _rewrite(
        tree,
        'def check(value):\n    x = "# ash-ignore-file: B101"\n    assert value\n',
    )
    assert _find(tree) == []
    assert_no_ash_warning(capture)


def test_undecodable_bytes_in_a_rule_id_are_named_without_echo(tree, capture):
    data = (
        b"def check(value):\n    assert value  # ash-ignore: B1"
        + UNDECODABLE_UTF8
        + b"01 "
        + CANARY.encode()
        + b"\n"
    )
    write_bytes(tree / "src/b.py", data)
    found = _find(tree)
    assert len(found) == 1 and found[0].line_number == 2
    assert_ash_warning_naming(capture, "src/b.py", "line 2", "not UTF-8")
    assert_not_echoed(ash_messages(capture))


def test_undecodable_bytes_elsewhere_on_the_file_change_nothing(tree, capture):
    data = (
        b"# " + UNDECODABLE_UTF8 + b"\n"
        b"    assert value  # ash-ignore: B101 test-only check\n"
    )
    write_bytes(tree / "src/b.py", data)
    assert _summary(_find(tree)) == [(2, "B101")]
    assert_no_ash_warning(capture)


def test_a_missing_file_holds_no_directive_and_the_others_still_apply(tree, capture):
    os.remove(tree / "src/b.py")
    assert _find(tree) == []
    assert_no_ash_warning(capture)
    state = _pass(tree)
    assert state["src/a.py"] is True
    assert state["src/c.py"] is True
    assert state["src/b.py"] is False


def test_a_file_name_with_a_nul_names_no_file(tree, capture):
    bad = tree / ("src/b" + chr(0) + ".py")
    assert find_inline_suppressions(bad, scan_root=tree) == []
    assert_no_ash_warning(capture)


def test_a_file_name_with_a_lone_surrogate_is_named_escaped(tree, capture):
    bad = tree / ("src/b" + LONE_SURROGATE + ".py")
    assert find_inline_suppressions(bad, scan_root=tree) == []
    record = assert_ash_warning_naming(capture, "Could not read", "not applied")
    message = record.getMessage()
    message.encode("utf-8")
    assert chr(92) + "ud800" in message


def test_a_directory_in_place_of_the_file_is_still_named(tree, capture):
    os.remove(tree / "src/b.py")
    (tree / "src/b.py").mkdir()
    assert _find(tree) == []
    assert_ash_warning_naming(capture, "were not read")


def test_a_file_with_no_final_newline_still_applies(tree, capture):
    _rewrite(tree, "def check(value):\n    assert value  # ash-ignore: B101 last line")
    assert _summary(_find(tree)) == [(2, "B101")]
    assert_no_ash_warning(capture)


def test_an_oversized_reason_is_kept_whole(tree, capture):
    big = oversized_text(1024 * 1024)
    _rewrite(tree, f"def check(value):\n    assert value  # ash-ignore: B101 {big}\n")
    found = _find(tree)
    assert found[0].reason == big
    assert_no_ash_warning(capture)


def test_a_reason_stops_at_a_carriage_return(tree):
    _rewrite(
        tree, "def check(value):\n    assert value  # ash-ignore: B101 why\rsecret\n"
    )
    assert _find(tree)[0].reason == "why"


@pytest.mark.skipif(
    os.name != "posix", reason="a symbolic link needs a posix file system"
)
def test_a_link_out_of_the_tree_is_refused_with_a_warning(
    tree, tmp_path_factory, capture
):
    outside = tmp_path_factory.mktemp("outside") / "secret.py"
    write_text(outside, "x = 1  # ash-ignore: B101 outside\n")
    os.remove(tree / "src/b.py")
    os.symlink(outside, tree / "src/b.py")
    assert _find(tree) == []
    assert_ash_warning_naming(capture, "Inline suppressions in")


class _CountedSpans(list):
    """The quoted spans of one line, counting how often they are walked."""

    def __init__(self, spans, counts):
        super().__init__(spans)
        self._counts = counts

    def __iter__(self):
        self._counts["walks"] += 1
        return super().__iter__()


def _count_span_walks(monkeypatch):
    counts = {"lists": 0, "walks": 0}
    real = suppression_matcher._quoted_spans

    def counting(line):
        counts["lists"] += 1
        return _CountedSpans(real(line), counts)

    monkeypatch.setattr(suppression_matcher, "_quoted_spans", counting)
    return counts


class _CountedPattern:
    """A directive pattern that counts its match attempts."""

    def __init__(self, pattern, counts):
        self._pattern = pattern
        self._counts = counts

    def match(self, line, position=0):
        self._counts["full"] += 1
        return self._pattern.match(line, position)


def _count_full_matches(monkeypatch):
    counts = {"full": 0}
    markers = suppression_matcher._MARKER_OF
    for name in ("_INLINE_PATTERNS", "_NEXT_LINE_PATTERNS"):
        stand_ins = []
        for pattern in getattr(suppression_matcher, name):
            stand_in = _CountedPattern(pattern, counts)
            monkeypatch.setitem(markers, stand_in, markers[pattern])
            stand_ins.append(stand_in)
        monkeypatch.setattr(suppression_matcher, name, stand_ins)
    return counts


def test_the_spans_of_a_line_are_walked_a_fixed_number_of_times(
    tree, capture, monkeypatch
):
    """Work, not time. A marker inside a string cost a walk over every span of
    its line, so k strings holding markers cost k walks of k spans. Placed among
    the spans by bisection, the walks are the same for any k."""
    counts = _count_span_walks(monkeypatch)
    walks = {}
    for markers in (40, 160):
        counts.update(lists=0, walks=0)
        _rewrite(tree, "x = 1  " + '"# ash-ignore: B101" ' * markers + "\n")
        assert _find(tree) == []
        assert counts["lists"] >= 1
        walks[markers] = counts["walks"]
    assert walks[160] == walks[40], walks
    assert_no_ash_warning(capture)


def test_the_full_patterns_are_matched_once_however_many_directives_a_line_holds(
    tree, monkeypatch
):
    """Work, not time. Each of k directives on a line was tried against the four
    full patterns, which end in ``(.*)?$`` and read to the end of the line, so the
    attempts grew with k. Whether a marker names a rule id is read from its first
    characters, so only the directive that is read is matched in full."""
    counts = _count_full_matches(monkeypatch)
    attempts = {}
    for directives in (40, 160):
        counts["full"] = 0
        _rewrite(tree, "x = 1  " + "# ash-ignore: B101 ok " * directives + "\n")
        assert _summary(_find(tree)) == [(1, "B101")]
        attempts[directives] = counts["full"]
    assert attempts[40] >= 1
    assert attempts[160] == attempts[40], attempts


def _problem_lines(count):
    """``count`` lines that each hold one directive with no rule id."""
    return "".join(f"x{n} = 1  # ash-ignore:\n" for n in range(count))


@pytest.mark.parametrize(
    "excess", [0, 1, 7], ids=["at-the-limit", "one-over", "seven-over"]
)
def test_a_file_with_more_problems_than_the_limit_is_told_how_many_were_left_out(
    tree, capture, excess
):
    limit = suppression_matcher.MAX_DIRECTIVE_WARNINGS_PER_FILE
    _rewrite(tree, _problem_lines(limit + excess))
    assert _find(tree) == []
    reported = [
        r for r in ash_warnings(capture) if "names no rule id" in r.getMessage()
    ]
    left_out = [r for r in ash_warnings(capture) if " more " in r.getMessage()]
    assert len(reported) == limit
    if excess:
        assert len(left_out) == 1
        assert_ash_warning_naming(capture, "src/b.py", f"and {excess} more")
    else:
        assert left_out == []
    assert len(ash_warnings(capture)) == len(reported) + len(left_out)


def test_the_count_left_out_is_said_once_however_often_the_file_is_read(tree, capture):
    limit = suppression_matcher.MAX_DIRECTIVE_WARNINGS_PER_FILE
    _rewrite(tree, _problem_lines(limit + 3))
    for _ in range(3):
        assert _find(tree) == []
    assert len(ash_warnings(capture)) == limit + 1


def test_each_file_has_its_own_limit(tree, capture):
    limit = suppression_matcher.MAX_DIRECTIVE_WARNINGS_PER_FILE
    for name in ("src/a.py", "src/b.py"):
        write_text(tree / name, _problem_lines(limit + 2))
        assert _find(tree, name) == []
    assert len(ash_warnings(capture)) == 2 * (limit + 1)


def _said(capture, *needles):
    return [
        r for r in ash_warnings(capture) if all(n in r.getMessage() for n in needles)
    ]


def test_a_directive_problem_is_told_again_to_the_next_scan_over_the_same_tree(
    tree, capture
):
    """An MCP server runs scan after scan in one process. What had been said was
    remembered for the life of the process, so the second scan over a tree was
    told nothing; it is remembered for the scan, and a new context is a new scan."""
    _rewrite(tree, "def check(value):\n    assert value  # ash-ignore:\n")
    _pass(tree)
    _pass(tree)
    assert len(_said(capture, "src/b.py", "names no rule id")) == 2


def test_the_passes_of_one_scan_tell_a_directive_problem_once(tree, capture):
    """Each scanner's pass and the merged pass of one scan share its context, so
    its receipts: the problem is still said once."""
    _rewrite(tree, "def check(value):\n    assert value  # ash-ignore:\n")
    context = _context(tree)
    for _ in range(3):
        _pass(tree, context)
    assert len(_said(capture, "src/b.py", "names no rule id")) == 1


@pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="a file with no permission bits is unreadable only to a non-root user",
)
def test_an_unreadable_file_is_told_again_to_the_next_scan(tree, capture):
    path = tree / "src/b.py"
    os.chmod(path, 0)
    try:
        _pass(tree)
        _pass(tree)
    finally:
        os.chmod(path, 0o644)
    assert len(_said(capture, "src/b.py", "Could not read")) == 2
