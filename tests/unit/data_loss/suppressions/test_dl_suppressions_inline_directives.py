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
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.suppressions.dl_suppressions_fixtures import sarif_report

pytestmark = pytest.mark.unit

A_PY = (
    "import subprocess\n"
    "subprocess.run(cmd, shell=True)  # ash-ignore: B602 constant command\n"
)
B_PY = "def check(value):\n    assert value  # ash-ignore: B101 test-only check\n"
C_PY = "# ash-ignore-next-line: B603 fixed argument list\nsubprocess.run(['ls'])\n"


@pytest.fixture(autouse=True)
def _fresh_warning_state(monkeypatch):
    monkeypatch.setattr(
        suppression_matcher, "_WARNED_UNREAD_SOURCE", set(), raising=False
    )
    monkeypatch.setattr(suppression_matcher, "_WARNED_DIRECTIVES", set(), raising=False)


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "src").mkdir()
    write_text(tmp_path / "src/a.py", A_PY)
    write_text(tmp_path / "src/b.py", B_PY)
    write_text(tmp_path / "src/c.py", C_PY)
    return tmp_path


def _summary(found):
    return [(s.line_number, s.rule_id) for s in found]


def _pass(tree):
    (tree / "out").mkdir(exist_ok=True)
    report = apply_suppressions_to_sarif(
        sarif_report(
            [("B602", "src/a.py"), ("B101", "src/b.py"), ("B603", "src/c.py")]
        ),
        PluginContext(
            source_dir=tree,
            output_dir=tree / "out",
            config=AshConfig(project_name="dl"),
        ),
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


@pytest.mark.parametrize(
    "line",
    [
        "value = check(x)  # ash-ignore: B105 fixed  # ash-ignore-next-line: B101 test-only",
        "value = check(x)  # ash-ignore-next-line: B101 test-only  # ash-ignore: B105 fixed",
        "value = check(x)  # ash-ignore: B105 fixed  # ash-ignore: B101 test-only",
    ],
    ids=["inline-then-next", "next-then-inline", "two-inline"],
)
def test_a_second_directive_on_a_line_is_named(tree, capture, line):
    _rewrite(tree, f"{line}\nassert value\n")
    found = _find(tree)
    assert _summary(found) == [(1, "B105")]
    assert_ash_warning_naming(capture, "src/b.py", "line 1", "second directive")
    # Fail closed: the second directive is not applied, so the finding on the
    # line it covers stays visible.
    assert _pass(tree)["src/b.py"] is False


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
