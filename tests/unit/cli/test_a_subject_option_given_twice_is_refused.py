# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A single-value subject option given more than once is refused, naming every value.

``--source-git``, ``--git-ref``, ``--git-depth``, ``--image-archive`` and
``--image-layout`` each take one value, and the parser keeps the last one it reads, so
a repeated option scanned the last value and said nothing of the others. The command
line refuses it with the usage exit (5) before any request rule, payload gate, clone
or scan runs, on ``ash scan``, on a bare ``ash`` and before the ``scan`` word.

Every row replaces the work behind the refusal with a recorder: the clone, the two
payload gates and the scan. A refused row leaves all four untouched, and an accepted
row shows which value each recorder was handed. A refused row also asserts the new
message itself, because exit 5 alone is what an unrelated refusal gives too.
"""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest
from typer.main import get_command
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

pytestmark = pytest.mark.unit

URL = "https://example.invalid/repo.git"
OTHER_URL = "https://example.invalid/other.git"
THIRD_URL = "https://example.invalid/third.git"
USERINFO_URL = "https://user:token@example.invalid/one.git"  # pragma: allowlist secret
USERINFO_OTHER_URL = USERINFO_URL.replace("one", "two")

#: The option, two different values for it, what a scan takes one of, and the
#: options the value needs beside it (--git-ref and --git-depth qualify --source-git).
SUBJECT_OPTIONS = [
    pytest.param("--source-git", (URL, OTHER_URL), "clone", (), id="source-git"),
    pytest.param(
        "--git-ref",
        ("branch-one", "branch-two"),
        "ref",
        ("--source-git", URL),
        id="git-ref",
    ),
    pytest.param(
        "--git-depth", ("11", "22"), "depth", ("--source-git", URL), id="git-depth"
    ),
    pytest.param(
        "--image-archive",
        ("first.tar", "second.tar"),
        "image archive",
        (),
        id="image-archive",
    ),
    pytest.param(
        "--image-layout",
        ("first-layout", "second-layout"),
        "image layout",
        (),
        id="image-layout",
    ),
]
SOURCE_GIT = SUBJECT_OPTIONS[0].values
IMAGE_ARCHIVE = SUBJECT_OPTIONS[3].values
IMAGE_LAYOUT = SUBJECT_OPTIONS[4].values


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    # Every ASH_* variable, so a shell that exports one cannot change a row.
    for name in list(os.environ):
        if name.startswith("ASH_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(tmp_path)


class _Recorders:
    """The names the command calls once it has accepted its options."""

    def __init__(self, clone, archive, layout, scan):
        self.clone = clone
        self.archive = archive
        self.layout = layout
        self.scan = scan

    def calls(self) -> dict[str, int]:
        return {
            name: recorder.call_count
            for name, recorder in vars(self).items()
            if recorder.call_count
        }


@pytest.fixture
def recorders(tmp_path):
    source = tmp_path / "clone"
    source.mkdir()
    with (
        patch(
            "automated_security_helper.cli.scan._clone_git_source",
            return_value=source.as_posix(),
        ) as clone,
        patch(
            "automated_security_helper.utils.image_payload_refusals.image_archive_refusal",
            return_value=None,
        ) as archive,
        patch(
            "automated_security_helper.utils.image_payload_refusals.image_layout_refusal",
            return_value=None,
        ) as layout,
        patch("automated_security_helper.cli.scan.run_ash_scan") as scan,
    ):
        yield _Recorders(clone, archive, layout, scan)


def _scan(*arguments: str):
    return CliRunner().invoke(app, ["scan", *arguments])


def _ash(*arguments: str):
    return CliRunner().invoke(app, list(arguments))


def _given(option: str, values: tuple[str, ...], equals: tuple[bool, ...] = ()):
    """One *option* per value; *equals* marks the ones spelled ``--opt=value``."""
    tokens: list[str] = []
    for index, value in enumerate(values):
        if index < len(equals) and equals[index]:
            tokens.append(f"{option}={value}")
        else:
            tokens += [option, value]
    return tokens


def _refusal_line(output: str, anchor: str) -> str:
    holding = [line for line in output.splitlines() if anchor in line]
    assert len(holding) == 1, output
    return holding[0]


def _assert_refused(result, recorders, option, values, noun):
    """Exit 5, one line naming the option and every value in order, no work done."""
    output = result.output
    assert result.exit_code == ASH_EXIT_USAGE_ERROR, output
    assert recorders.calls() == {}, output
    refusal = _refusal_line(output, next(v for v in reversed(values) if v))
    assert option in refusal, output
    last = -1
    for value in values:
        found = refusal.find(value, last + 1)
        assert found > last, (value, refusal)
        last = found
    for value in {v for v in values if v}:
        assert output.count(value) == values.count(value), (value, output)
    assert f"A scan takes one {noun}, so name it once." in refusal, output


class TestEachOptionGivenTwiceIsRefused:
    @pytest.mark.parametrize(("option", "values", "noun", "beside"), SUBJECT_OPTIONS)
    def test_on_scan_both_values_are_named_in_order(
        self, recorders, option, values, noun, beside
    ):
        result = _scan(*beside, *_given(option, values))
        _assert_refused(result, recorders, option, values, noun)

    @pytest.mark.parametrize(
        ("option", "values", "noun", "beside"), [SOURCE_GIT, IMAGE_LAYOUT]
    )
    @pytest.mark.parametrize(
        "equals",
        [(True, False), (False, True)],
        ids=["equals-first", "equals-second"],
    )
    def test_the_equals_and_the_space_spelling_both_count(
        self, recorders, option, values, noun, beside, equals
    ):
        result = _scan(*beside, *_given(option, values, equals))
        _assert_refused(result, recorders, option, values, noun)

    @pytest.mark.parametrize(
        ("option", "values", "noun", "beside"), [SOURCE_GIT, IMAGE_ARCHIVE]
    )
    def test_on_a_bare_ash_the_root_callback_refuses_it_too(
        self, recorders, option, values, noun, beside
    ):
        result = _ash(*beside, *_given(option, values))
        _assert_refused(result, recorders, option, values, noun)

    def test_a_value_before_scan_and_another_after_it_are_both_named(self, recorders):
        result = _ash("--source-git", URL, "scan", "--source-git", OTHER_URL)
        _assert_refused(result, recorders, "--source-git", (URL, OTHER_URL), "clone")

    def test_two_values_before_scan_are_both_named(self, recorders):
        result = _ash("--source-git", URL, "--source-git", OTHER_URL, "scan")
        _assert_refused(result, recorders, "--source-git", (URL, OTHER_URL), "clone")

    def test_two_values_before_scan_and_one_after_it_are_all_named(self, recorders):
        values = (URL, OTHER_URL, THIRD_URL)
        result = _ash(
            "--source-git",
            URL,
            "--source-git",
            OTHER_URL,
            "scan",
            "--source-git",
            THIRD_URL,
        )
        _assert_refused(result, recorders, "--source-git", values, "clone")

    def test_a_depth_before_scan_and_another_after_it_are_both_named(self, recorders):
        result = _ash(
            "--source-git", URL, "--git-depth", "11", "scan", "--git-depth", "22"
        )
        _assert_refused(result, recorders, "--git-depth", ("11", "22"), "depth")

    def test_an_archive_before_scan_and_another_after_it_are_both_named(
        self, recorders
    ):
        values = ("first.tar", "second.tar")
        result = _ash(
            "--image-archive", values[0], "scan", "--image-archive", values[1]
        )
        _assert_refused(result, recorders, "--image-archive", values, "image archive")

    def test_the_same_value_twice_is_refused_the_same_way(self, recorders):
        values = ("same-layout", "same-layout")
        result = _scan(*_given("--image-layout", values))
        _assert_refused(result, recorders, "--image-layout", values, "image layout")

    def test_three_depths_are_all_named_in_order(self, recorders):
        values = ("11", "22", "33")
        result = _scan("--source-git", URL, *_given("--git-depth", values))
        _assert_refused(result, recorders, "--git-depth", values, "depth")

    @pytest.mark.parametrize(
        ("values", "equals"),
        [(("", URL), (True, False)), ((URL, ""), (False, True))],
        ids=["empty-first", "empty-last"],
    )
    def test_an_empty_value_is_shown_as_empty(self, recorders, values, equals):
        result = _scan(*_given("--source-git", values, equals))
        _assert_refused(result, recorders, "--source-git", values, "clone")
        assert "'' (empty)" in result.output, result.output

    def test_a_value_holding_a_newline_stays_on_one_line_and_is_shown_once(
        self, recorders
    ):
        values = ("first\nline.tar", "second.tar")
        result = _scan(*_given("--image-archive", values))
        output = result.output
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, output
        assert recorders.calls() == {}, output
        refusal = _refusal_line(output, "second.tar")
        assert "first\\x0aline.tar" in refusal, output
        assert "--image-archive" in refusal, output
        assert output.count("first") == 1 and "first\nline" not in output, output

    def test_a_help_spelling_that_is_a_value_is_not_a_help_request(self, recorders):
        result = _scan(
            "--source-git",
            URL,
            "--source-git",
            OTHER_URL,
            "--output-dir",
            "--help",
        )
        _assert_refused(result, recorders, "--source-git", (URL, OTHER_URL), "clone")

    def test_a_request_rule_that_would_refuse_a_value_does_not_run_first(
        self, recorders
    ):
        values = ("ext::sh -c id", "file:///etc")
        result = _scan(*_given("--source-git", values))
        _assert_refused(result, recorders, "--source-git", values, "clone")
        assert "not_permitted" not in result.output, result.output

    def test_the_option_repeated_first_is_the_one_named(self, recorders):
        result = _scan(
            "--source-git",
            URL,
            "--git-ref",
            "branch-one",
            "--git-ref",
            "branch-two",
            "--source-git",
            OTHER_URL,
        )
        values = ("branch-one", "branch-two")
        _assert_refused(result, recorders, "--git-ref", values, "ref")
        assert OTHER_URL not in result.output, result.output

    def test_it_is_the_first_repeat_as_typed_not_the_first_option_declared(
        self, recorders
    ):
        result = _scan(
            "--git-ref",
            "branch-one",
            "--source-git",
            URL,
            "--source-git",
            OTHER_URL,
            "--git-ref",
            "branch-two",
        )
        _assert_refused(result, recorders, "--source-git", (URL, OTHER_URL), "clone")
        assert "branch-two" not in result.output, result.output


class TestASourceGitValueIsShownWithoutItsCredentials:
    def test_the_user_info_is_replaced_and_the_host_and_path_stay(self, recorders):
        result = _scan(
            "--source-git",
            USERINFO_URL,
            "--source-git",
            USERINFO_OTHER_URL,
        )
        output = result.output
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, output
        assert recorders.calls() == {}, output
        refusal = _refusal_line(output, "two.git")
        first = refusal.find("https://<userinfo>@example.invalid/one.git")
        second = refusal.find("https://<userinfo>@example.invalid/two.git")
        assert 0 <= first < second, refusal
        assert "user:token" not in output and "token@" not in output, output
        assert "A scan takes one clone, so name it once." in refusal, output

    def test_a_credential_named_query_value_is_hidden(self, recorders):
        first = f"{URL}?private_token=hunter2one"
        second = f"{OTHER_URL}?access_token=hunter2two"
        result = _scan("--source-git", first, "--source-git", second)
        output = result.output
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, output
        assert recorders.calls() == {}, output
        assert f"{URL}?private_token=<hidden>" in output, output
        assert f"{OTHER_URL}?access_token=<hidden>" in output, output
        assert "hunter2" not in output, output

    def test_the_other_options_values_are_shown_as_given(self, recorders):
        values = (USERINFO_URL, USERINFO_OTHER_URL)
        result = _scan(*_given("--image-layout", values))
        _assert_refused(result, recorders, "--image-layout", values, "image layout")
        assert "<userinfo>" not in result.output, result.output


class TestOptionsGivenOnceKeepTheirBehavior:
    """The controls: green before the check and after it."""

    def test_a_source_git_given_once_reaches_the_clone_with_its_value(self, recorders):
        result = _scan("--source-git", URL)
        assert result.exit_code == 0, result.output
        assert recorders.clone.call_count == 1
        assert recorders.clone.call_args.args[1:] == (URL, None, 1)

    def test_a_ref_given_once_reaches_the_clone_with_its_value(self, recorders):
        result = _scan("--source-git", URL, "--git-ref", "branch-one")
        assert result.exit_code == 0, result.output
        assert recorders.clone.call_count == 1
        assert recorders.clone.call_args.args[1:] == (URL, "branch-one", 1)

    def test_a_depth_given_once_reaches_the_clone_with_its_value(self, recorders):
        result = _scan("--source-git", URL, "--git-depth", "11")
        assert result.exit_code == 0, result.output
        assert recorders.clone.call_count == 1
        assert recorders.clone.call_args.args[1:] == (URL, None, 11)

    def test_an_image_archive_given_once_reaches_its_gate_and_scan(self, recorders):
        result = _scan("--image-archive", "first.tar")
        assert result.exit_code == 0, result.output
        assert recorders.archive.call_count == 1
        assert recorders.archive.call_args.args == ("first.tar",)
        assert recorders.scan.call_count == 1
        assert recorders.scan.call_args.kwargs["image_archive"] == "first.tar"

    def test_an_image_layout_given_once_reaches_its_gate_and_scan(self, recorders):
        result = _scan("--image-layout", "first-layout")
        assert result.exit_code == 0, result.output
        assert recorders.layout.call_count == 1
        assert recorders.layout.call_args.args == ("first-layout",)
        assert recorders.scan.call_count == 1
        assert recorders.scan.call_args.kwargs["image_layout"] == "first-layout"

    def test_a_source_git_before_the_scan_word_reaches_the_clone_once(self, recorders):
        result = _ash("--source-git", URL, "scan")
        assert result.exit_code == 0, result.output
        assert recorders.clone.call_count == 1
        assert recorders.clone.call_args.args[1] == URL

    def test_a_source_git_on_a_bare_ash_reaches_the_clone_once(self, recorders):
        result = _ash("--source-git", URL)
        assert result.exit_code == 0, result.output
        assert recorders.clone.call_count == 1
        assert recorders.clone.call_args.args[1] == URL

    def test_a_repeated_image_is_still_a_batch(self, recorders):
        first = "registry.example.com/team/a:1"
        second = "registry.example.com/team/b:2"
        result = _scan("--image", first, "--image", second)
        assert result.exit_code == 0, result.output
        assert recorders.scan.call_count == 2
        handed = [call.kwargs["image"] for call in recorders.scan.call_args_list]
        assert handed == [first, second]

    def test_two_image_options_keep_their_own_refusal(self, recorders):
        expected = (
            "--image-archive, --image-layout each name the one image to scan, so "
            "only one may be given. Keep the one that says where the image is."
        )
        result = _scan("--image-archive", "first.tar", "--image-layout", "layout")
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert expected in result.output, result.output
        assert "takes one" not in result.output, result.output
        assert recorders.calls() == {}, result.output

    def test_a_clone_beside_a_directory_keeps_that_refusal(self, recorders, tmp_path):
        expected = (
            "--source-git cannot be combined with --source-dir: one scan has one "
            "subject, and the clone has no working-tree state to read. Scan the "
            "repository on its own."
        )
        result = _scan("--source-git", URL, "--source-dir", str(tmp_path))
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert expected in result.output, result.output
        assert "takes one" not in result.output, result.output
        assert recorders.calls() == {}, result.output

    def test_a_ref_that_reads_like_the_option_is_the_refs_value_not_a_repeat(
        self, recorders
    ):
        # "--source-git" after --git-ref is the ref's value, as the parser reads it.
        result = _scan("--source-git", URL, "--git-ref", "--source-git")
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert "must not begin with '-'" in result.output, result.output
        assert "takes one" not in result.output, result.output
        assert recorders.calls() == {}, result.output


class TestAHelpRequestOnTheSameLineBehavesAsBefore:
    def test_scan_help_with_a_repeated_option_prints_the_help(self, recorders):
        result = _scan("--source-git", URL, "--source-git", OTHER_URL, "--help")
        assert result.exit_code == 0, result.output
        assert "Usage:" in result.output, result.output
        assert "takes one" not in result.output, result.output
        assert recorders.calls() == {}, result.output

    def test_a_bare_ash_help_with_a_repeated_option_prints_the_help(self, recorders):
        result = _ash("--source-git", URL, "--source-git", OTHER_URL, "--help")
        assert result.exit_code == 0, result.output
        assert "Usage:" in result.output, result.output
        assert "takes one" not in result.output, result.output
        assert recorders.calls() == {}, result.output

    def test_scan_help_after_repeated_options_before_the_scan_word_prints_the_help(
        self, recorders
    ):
        result = _ash("--source-git", URL, "--source-git", OTHER_URL, "scan", "--help")
        assert result.exit_code == 0, result.output
        assert "Usage:" in result.output, result.output
        assert "takes one" not in result.output, result.output
        assert recorders.calls() == {}, result.output

    def test_scan_help_after_a_root_value_and_a_scan_value_prints_the_help(
        self, recorders
    ):
        result = _ash("--source-git", URL, "scan", "--source-git", OTHER_URL, "--help")
        assert result.exit_code == 0, result.output
        assert "Usage:" in result.output, result.output
        assert "takes one" not in result.output, result.output
        assert recorders.calls() == {}, result.output

    def test_the_skeleton_with_a_repeated_option_prints_the_skeleton(self, recorders):
        result = _scan(
            "--source-git", URL, "--source-git", OTHER_URL, "--generate-cli-skeleton"
        )
        assert result.exit_code == 0, result.output
        assert '"source_git"' in result.output, result.output
        assert "takes one" not in result.output, result.output
        assert recorders.calls() == {}, result.output


class TestAScanTokenThatDoesNotParseIsReportedAsBefore:
    """A usage error in the scan's own tokens is the one reported.

    The repeat refusal names every value the option is given. When the tokens after
    ``scan`` do not parse, those values cannot all be read, so the line is refused
    for the parse error, as it is on a line that repeats nothing.
    """

    def test_an_unknown_option_after_scan_is_the_error_reported(self, recorders):
        result = _ash(
            "--source-git",
            URL,
            "--source-git",
            OTHER_URL,
            "scan",
            "--source-git",
            THIRD_URL,
            "--no-such-option",
        )
        output = result.output
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, output
        assert recorders.calls() == {}, output
        assert "No such option" in output, output
        assert "--no-such-option" in output, output
        assert "is given" not in output, output

    def test_an_option_without_its_value_after_scan_is_the_error_reported(
        self, recorders
    ):
        result = _ash(
            "--source-git",
            URL,
            "--source-git",
            OTHER_URL,
            "scan",
            "--source-git",
            THIRD_URL,
            "--git-ref",
        )
        output = result.output
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, output
        assert recorders.calls() == {}, output
        assert "requires an argument" in output, output
        assert "is given" not in output, output


class TestShellCompletionIsLeftAlone:
    """Completion parses a partial line: it keeps reading the values as it did."""

    def test_the_root_reads_a_repeated_option_without_refusing_it(self):
        root = get_command(app)
        ctx = root.make_context(
            "ash",
            ["--source-git", URL, "--source-git", OTHER_URL],
            resilient_parsing=True,
        )
        assert ctx.params["source_git"] == OTHER_URL

    def test_the_scan_reads_a_repeated_option_without_refusing_it(self):
        root = get_command(app)
        root_ctx = root.make_context("ash", ["scan"], resilient_parsing=True)
        scan = root.get_command(root_ctx, "scan")
        ctx = scan.make_context(
            "scan",
            ["--source-git", URL, "--source-git", OTHER_URL],
            parent=root_ctx,
            resilient_parsing=True,
        )
        assert ctx.params["source_git"] == OTHER_URL
