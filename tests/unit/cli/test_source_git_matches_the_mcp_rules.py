# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``ash scan --source-git`` takes a remote repository on the MCP tool's rules.

The MCP ``set_source_git`` tool's request rules are the contract: the tool runs
them one by one, the CLI runs them through one function
(``source_delivery.validated_remote_clone_request``), and the rows below hold the
two surfaces together. Every request goes to both, with the operator's host
allowlist opened wide for the tool (the allowlist is the one rule that differs:
the MCP server acts for a remote client, so its operator lists the hosts; on the
command line the person typing the URL is the operator). A request one refuses,
the other refuses with the same ``error_type``; one the tool accepts, the CLI
accepts. No git runs and no host is contacted: the clone itself is replaced by a
fake at the one seam each surface has.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.cli.mcp import source_delivery
from automated_security_helper.cli.mcp.source_delivery import (
    ASH_MCP_GIT_ALLOWED_HOSTS_ENV,
    CloneRequestRefused,
    clone_remote_source,
    validated_remote_clone_request,
)
from automated_security_helper.cli.mcp_tools import mcp_set_source_git
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR
from tests.utils import source_delivery_doubles as doubles

pytestmark = pytest.mark.unit

#: The shared fixtures, bound to this module's namespace so pytest finds them here.
read_only_files = doubles.read_only_files
windows_semantics = doubles.windows_semantics

URL = "https://example.com/team/repo.git"

#: (id, url, ref, depth, ssh_key_id, the error_type both surfaces answer, or None)
REQUESTS = [
    ("https", URL, None, 1, None, None),
    ("https with a ref", URL, "main", 5, None, None),
    ("ssh url", "ssh://git@example.com/team/repo.git", None, 1, None, None),
    ("scp-like", "git@example.com:team/repo.git", None, 1, None, None),
    (
        "option-like url",
        "--upload-pack=touch /tmp/x",
        None,
        1,
        None,
        "clone_url_not_permitted",
    ),
    ("ext transport", "ext::sh -c id", None, 1, None, "clone_url_not_permitted"),
    (
        "control char",
        "https://example.com/a\x00b",
        None,
        1,
        None,
        "clone_url_not_permitted",
    ),
    (
        "plain http",
        "http://example.com/team/repo.git",
        None,
        1,
        None,
        "clone_url_not_permitted",
    ),
    (
        "git protocol",
        "git://example.com/team/repo.git",
        None,
        1,
        None,
        "clone_url_not_permitted",
    ),
    ("option-like ref", URL, "--output=x", 1, None, "clone_ref_not_permitted"),
    ("depth zero", URL, None, 0, None, "invalid_clone_depth"),
    ("depth too large", URL, None, 100000, None, "invalid_clone_depth"),
    ("local path", "/etc", None, 1, None, "local_clone_source_refused"),
    ("relative path", "../elsewhere", None, 1, None, "local_clone_source_refused"),
    ("file url", "file:///etc", None, 1, None, "local_clone_source_refused"),
    ("ssh key id", URL, None, 1, "key-1", "ssh_key_not_registered"),
]


@pytest.fixture
def all_hosts_allowed(monkeypatch):
    monkeypatch.setenv(ASH_MCP_GIT_ALLOWED_HOSTS_ENV, "example.com")


@pytest.mark.parametrize("case", REQUESTS, ids=[case[0] for case in REQUESTS])
def test_both_surfaces_give_one_answer(case, all_hosts_allowed, tmp_path):
    _name, url, ref, depth, key, expected = case

    with patch.object(
        source_delivery, "set_source_git", return_value=tmp_path
    ) as cloned:
        tool = mcp_set_source_git(
            url, ref, ssh_key_id=key, depth=depth, session_id="parity-session"
        )

    try:
        validated_remote_clone_request(url, ref, depth, key)
        shared = None
    except CloneRequestRefused as refusal:
        shared = refusal.error_type

    assert shared == expected
    if expected is None:
        assert tool["success"] is True and cloned.call_count == 1
    else:
        assert tool["success"] is False
        assert tool["error_type"] == expected
        assert cloned.call_count == 0


def test_the_host_allowlist_is_the_one_rule_only_the_tool_applies(monkeypatch):
    monkeypatch.delenv(ASH_MCP_GIT_ALLOWED_HOSTS_ENV, raising=False)
    answer = mcp_set_source_git(URL, session_id="parity-session")
    assert answer["error_type"] == "clone_host_not_permitted"
    # The command line's request rules do not read the operator's list.
    assert validated_remote_clone_request(URL)[3] == ("https", "example.com", 443)


class TestTheCloneIsGitInTheSameEnvironment:
    def test_the_clone_runs_with_the_deliverys_environment_under_the_destination(
        self, tmp_path
    ):
        seen = {}

        def fake_clone(url, ref, *, depth, target, env, git=None):
            seen.update(url=url, ref=ref, depth=depth, target=target, env=env)

        with (
            patch.object(source_delivery, "_clone", fake_clone),
            patch.object(
                source_delivery, "_git_executable", return_value="/usr/bin/git"
            ),
        ):
            source = clone_remote_source(URL, "v1", depth=3, destination=tmp_path)

        assert source == tmp_path / "source" == seen["target"]
        assert (seen["url"], seen["ref"], seen["depth"]) == (URL, "v1", 3)
        assert seen["env"]["HOME"] == str(tmp_path / "home")
        assert seen["env"]["GIT_CONFIG_NOSYSTEM"] == "1"
        assert seen["env"]["GIT_TERMINAL_PROMPT"] == "0"
        # The clone's ssh is the delivery's own, which reads no identity file, no
        # agent and no configuration file: what the help of --source-git says of the
        # operator's credentials is this command, not the operator's ssh.
        ssh = seen["env"]["GIT_SSH_COMMAND"]
        assert ssh == source_delivery._GIT_SSH_COMMAND
        assert "IdentityFile=none" in ssh and "IdentityAgent=none" in ssh

    def test_a_refused_request_runs_nothing(self, tmp_path):
        with patch.object(source_delivery, "_clone") as clone:
            with pytest.raises(CloneRequestRefused):
                clone_remote_source("file:///etc", destination=tmp_path)
        assert clone.call_count == 0


def _scan(*options: str):
    return CliRunner().invoke(app, ["scan", "fs", *options])


def _scan_fs(tmp_path, values: dict, *options: str, clone=None):
    """``ash scan fs`` with a --cli-json-input document of *values*; nothing is cloned.

    Returns the result and the two stand-ins, for the clone and for the scan. A
    document is passed only when *values* holds something; *clone* is what the clone
    stand-in does when it is called.
    """
    arguments = ["scan", "fs", *options]
    if values:
        document = tmp_path / "scan.json"
        document.write_text(json.dumps(values), encoding="utf-8")
        arguments += ["--cli-json-input", str(document)]
    with (
        patch(
            "automated_security_helper.cli.mcp.source_delivery.clone_remote_source",
            side_effect=clone,
        ) as cloned,
        patch("automated_security_helper.cli.scan.run_ash_scan") as run,
    ):
        result = CliRunner().invoke(app, arguments)
    return result, cloned, run


#: The side borders of the panels that hold the options in ``--help``, and the
#: styling a console forced to a terminal writes. Both stand inside a help that
#: wraps onto several lines, so a phrase of it is looked for with them cut out.
_PANEL_BORDER = re.compile(r"[│|]")
_ANSI_STYLE = re.compile(r"\x1b\[[0-9;]*m")


def _printed_help(*words: str) -> str:
    """What ``ash <words> --help`` prints, on one line and without panel borders."""
    result = CliRunner().invoke(app, [*words, "--help"], prog_name="ash")
    assert result.exit_code == 0, result.output
    plain = _PANEL_BORDER.sub(" ", _ANSI_STYLE.sub("", result.output))
    return " ".join(plain.split())


class TestTheCommandLine:
    @pytest.mark.parametrize(
        "case",
        # A NUL cannot be on a command line, and the CLI has no ssh key option.
        [
            c
            for c in REQUESTS
            if c[5] is not None and c[4] is None and c[0] != "control char"
        ],
        ids=lambda c: c[0],
    )
    def test_a_refused_request_is_a_usage_error_before_any_clone(self, case):
        _name, url, ref, depth, _key, _expected = case
        # The "=" form: a value that starts with "-" is the option's value.
        args = [f"--source-git={url}"]
        if ref:
            args += [f"--git-ref={ref}"]
        args += [f"--git-depth={depth}"]
        with patch(
            "automated_security_helper.cli.mcp.source_delivery.clone_remote_source"
        ) as clone:
            result = _scan(*args)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert "--source-git" in result.output
        assert clone.call_count == 0

    @pytest.mark.parametrize(
        "other",
        [
            ("--source-dir", "."),
            ("--image", "alpine:3"),
            ("--staged",),
            ("--use-existing",),
            ("--changed-files-only",),
        ],
        ids=lambda o: o[0],
    )
    def test_it_cannot_be_combined_with_another_subject(self, other):
        result = _scan("--source-git", URL, *other)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert other[0] in result.output

    @pytest.mark.parametrize(
        ("other", "flag"),
        [
            pytest.param(("--staged",), "--staged", id="staged"),
            pytest.param(
                ("--changed-files-only", "--mode", "container"),
                "--changed-files-only",
                id="changed-files-only",
            ),
        ],
    )
    def test_the_conflict_is_named_before_the_mode_checks_of_the_option(
        self, other, flag, tmp_path, monkeypatch
    ):
        # Each of these is also refused by a check of its own mode: --staged outside
        # --mode precommit, --changed-files-only with --mode container. The advice
        # of either check (give the mode it wants) leads back to the refusal here,
        # so the conflict is what the operator is told first.
        for name in ("ASH_STAGED", "ASH_CHANGED_FILES_ONLY"):
            monkeypatch.delenv(name, raising=False)

        result, clone, run = _scan_fs(tmp_path, {}, "--source-git", URL, *other)

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert f"--source-git cannot be combined with {flag}" in result.output
        assert clone.call_count == 0
        assert run.call_count == 0

    @pytest.mark.parametrize(
        ("variable", "flag"),
        [
            pytest.param(
                "ASH_CHANGED_FILES_ONLY",
                "--changed-files-only",
                id="changed-files-only",
            ),
            pytest.param("ASH_STAGED", "--staged", id="staged"),
        ],
    )
    def test_a_flag_that_a_variable_set_is_named_by_the_variable(
        self, variable, flag, tmp_path, monkeypatch
    ):
        # A pull request job exports ASH_CHANGED_FILES_ONLY and the operator never
        # typed the flag, so the refusal names what set it, as the image refusals
        # do, and says what to unset.
        for name in ("ASH_STAGED", "ASH_CHANGED_FILES_ONLY"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv(variable, "true")

        result, clone, run = _scan_fs(tmp_path, {}, "--source-git", URL)

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        text = " ".join(result.output.split())
        assert (
            f"{variable} is set, and --source-git cannot be combined with {flag}"
            in text
        ), text
        assert f"Unset {variable} to scan the repository on its own." in text, text
        assert clone.call_count == 0
        assert run.call_count == 0

    def test_a_flag_typed_beside_its_variable_is_named_as_typed(
        self, tmp_path, monkeypatch
    ):
        # The control for the row above: the variable is named for what it set, and
        # a flag on the command line wins over it, so it is named as typed.
        monkeypatch.delenv("ASH_STAGED", raising=False)
        monkeypatch.setenv("ASH_CHANGED_FILES_ONLY", "true")

        result, clone, run = _scan_fs(
            tmp_path, {}, "--source-git", URL, "--changed-files-only"
        )

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        text = " ".join(result.output.split())
        assert "--source-git cannot be combined with --changed-files-only" in text, text
        assert "ASH_CHANGED_FILES_ONLY is set" not in text, text
        assert clone.call_count == 0
        assert run.call_count == 0

    def test_a_workspace_file_that_a_variable_names_is_named_by_the_variable(
        self, tmp_path, monkeypatch
    ):
        # `ash scan` with no subject still has the --workspace option, and
        # ASH_WORKSPACE fills it; `ash scan fs` has neither.
        monkeypatch.setenv("ASH_WORKSPACE", str(tmp_path / "dev.code-workspace"))
        with (
            patch(
                "automated_security_helper.cli.mcp.source_delivery.clone_remote_source"
            ) as clone,
            patch("automated_security_helper.cli.scan.run_ash_scan") as run,
        ):
            result = CliRunner().invoke(app, ["scan", "--source-git", URL])

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        text = " ".join(result.output.split())
        assert (
            "ASH_WORKSPACE is set, and --source-git cannot be combined with --workspace"
            in text
        ), text
        assert clone.call_count == 0
        assert run.call_count == 0

    @pytest.mark.parametrize(
        ("values", "options"),
        [
            pytest.param(
                {"source_git": URL, "source_dir": "svc-b"}, [], id="both-keys"
            ),
            pytest.param(
                {"source_git": URL, "--source-dir": "svc-b"}, [], id="the-flag-key"
            ),
            pytest.param(
                {"source_dir": "svc-b"}, ["--source-git", URL], id="a-typed-source-git"
            ),
        ],
    )
    def test_a_json_documents_source_dir_cannot_be_combined_with_it(
        self, values, options, tmp_path
    ):
        # A --cli-json-input document is named on this command line, so the
        # directory its `source_dir` names is given there, as --source-dir is. It is
        # refused before any clone, and the clone never stands in for it.
        result, clone, run = _scan_fs(tmp_path, values, *options)

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert "--source-git cannot be combined with --source-dir" in result.output
        assert clone.call_count == 0
        assert run.call_count == 0

    @pytest.mark.parametrize(
        ("values", "options"),
        [
            pytest.param({}, ["svc-b", "--source-git", URL], id="a-typed-path"),
            pytest.param({"source_git": URL, "path": "svc-b"}, [], id="the-path-key"),
        ],
    )
    def test_a_path_cannot_be_combined_with_it_either(self, values, options, tmp_path):
        # The other place a document can name the directory, which the line for its
        # `source_dir` key sends the reader to: refused as well, so neither key is
        # the way round the refusal.
        result, clone, run = _scan_fs(tmp_path, values, *options)

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert "--source-git cannot be combined with the PATH argument" in result.output
        assert clone.call_count == 0
        assert run.call_count == 0

    @pytest.mark.parametrize(
        "values",
        [
            pytest.param({}, id="no-document"),
            pytest.param({"source_dir": None}, id="a-null-source_dir-key"),
        ],
    )
    def test_the_source_dir_variable_is_not_a_second_directory(
        self, values, tmp_path, monkeypatch
    ):
        # The control for the rows above: ASH_SOURCE_DIR is ambient, as every
        # option's variable is, and a null key names nothing, so the clone is what is
        # scanned.
        monkeypatch.setenv("ASH_SOURCE_DIR", str(tmp_path / "from-env"))
        made = []

        def fake_clone(url, ref, *, depth, destination):
            source = Path(destination) / "source"
            source.mkdir()
            made.append(source)
            return source

        result, clone, run = _scan_fs(
            tmp_path, values, "--source-git", URL, clone=fake_clone
        )

        assert result.exit_code == 0, result.output
        (source,) = made
        assert clone.call_count == 1
        assert run.call_args.kwargs["source_dir"] == source.as_posix()

    def test_a_ref_or_depth_alone_is_refused(self):
        for option in (("--git-ref", "main"), ("--git-depth", "2")):
            result = _scan(*option)
            assert result.exit_code == ASH_EXIT_USAGE_ERROR
            assert "--source-git" in result.output

    def test_a_clone_becomes_the_source_and_is_removed_afterwards(self, tmp_path):
        made = []

        def fake_clone(url, ref, *, depth, destination):
            source = Path(destination) / "source"
            source.mkdir()
            (source / "app.py").write_text("x = 1\n", encoding="utf-8")
            made.append((url, ref, depth, Path(destination), source))
            return source

        with (
            patch(
                "automated_security_helper.cli.mcp.source_delivery.clone_remote_source",
                side_effect=fake_clone,
            ),
            patch("automated_security_helper.cli.scan.run_ash_scan") as run,
        ):
            result = _scan("--source-git", URL, "--git-ref", "v1", "--git-depth", "4")

        assert result.exit_code == 0, result.output
        ((url, ref, depth, root, source),) = made
        assert (url, ref, depth) == (URL, "v1", 4)
        assert run.call_args.kwargs["source_dir"] == source.as_posix()
        # The output directory is beside the working directory, not in the clone.
        assert not str(run.call_args.kwargs["output_dir"]).startswith(str(root))
        assert not root.exists()

    def test_a_clone_holding_a_read_only_file_is_removed_afterwards(
        self, tmp_path, monkeypatch, read_only_files, windows_semantics
    ):
        """A file the first removal refuses does not keep the clone on disk.

        git makes its pack files read-only, and Windows does not delete a read-only
        file, so the command's cleanup has to go on past the first refusal, as the
        MCP delivery's does (``source_delivery._remove_tree``). The doubles of that
        delivery's own tests stand the Windows rule in on every platform: the first
        removal refuses a file whose owner-write bit is clear. ``windows_semantics``
        applies them to ``source_delivery``'s ``os`` and ``shutil``, and the patch
        below to the ``shutil`` module itself, where a cleanup that imports
        ``shutil`` on its own gets ``rmtree``. Fails on
        ``shutil.rmtree(root, ignore_errors=True)``: the refusal is ignored, and
        the pack file and the directories above it stay.
        """
        monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
        roots = []

        def fake_clone(url, ref, *, depth, destination):
            roots.append(Path(destination))
            source = Path(destination) / "source"
            pack = source / ".git" / "objects" / "pack" / "pack.pack"
            pack.parent.mkdir(parents=True)
            pack.write_text("pack\n", encoding="utf-8")
            read_only_files(pack)
            return source

        windows_semantics()
        with (
            patch(
                "automated_security_helper.cli.mcp.source_delivery.clone_remote_source",
                side_effect=fake_clone,
            ),
            patch("automated_security_helper.cli.scan.run_ash_scan"),
            patch.object(shutil, "rmtree", doubles.rmtree_calling_windows_unlink),
        ):
            result = _scan("--source-git", URL)

        assert result.exit_code == 0, result.output
        (root,) = roots
        assert not root.exists(), f"the command left {root} behind"

    def test_a_clone_that_cannot_be_removed_is_named_and_the_exit_code_stays(
        self, tmp_path, monkeypatch
    ):
        """What stays on disk is named on stderr, and the scan keeps its exit code.

        ``_remove_tree`` answers False for a tree it could not finish deleting (a
        file another account owns). The scan is over by then, so the answer is a
        line that names the directory, not a failure of the command.
        """
        monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
        roots = []

        def fake_clone(url, ref, *, depth, destination):
            roots.append(Path(destination))
            source = Path(destination) / "source"
            source.mkdir()
            return source

        with (
            patch(
                "automated_security_helper.cli.mcp.source_delivery.clone_remote_source",
                side_effect=fake_clone,
            ),
            patch(
                "automated_security_helper.cli.mcp.source_delivery._remove_tree",
                return_value=False,
            ),
            patch("automated_security_helper.cli.scan.run_ash_scan"),
        ):
            result = _scan("--source-git", URL)

        assert result.exit_code == 0, result.output
        (root,) = roots
        output = result.stderr
        assert "--source-git: could not remove all of the temporary clone" in output
        assert f"delete this directory by hand: {root}" in output

    def test_a_clone_whose_removal_raises_is_named_and_the_exit_code_stays(
        self, tmp_path, monkeypatch
    ):
        """A removal that raises is answered like one that could not finish.

        ``_remove_tree`` suppresses ``OSError`` around ``shutil.rmtree`` and nothing
        else, so any other error leaves it, and the command runs it from the click
        context's close callback: the error replaced the scan's exit code with a
        traceback and exit 1, and the operator was not told where the clone stayed.
        The double raises ``RecursionError``, an error that is not an ``OSError``.
        """
        monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
        roots = []

        def fake_clone(url, ref, *, depth, destination):
            roots.append(Path(destination))
            source = Path(destination) / "source"
            source.mkdir()
            return source

        with (
            patch(
                "automated_security_helper.cli.mcp.source_delivery.clone_remote_source",
                side_effect=fake_clone,
            ),
            patch(
                "automated_security_helper.cli.mcp.source_delivery._remove_tree",
                side_effect=RecursionError("maximum recursion depth exceeded"),
            ),
            patch("automated_security_helper.cli.scan.run_ash_scan"),
        ):
            result = _scan("--source-git", URL)

        assert result.exit_code == 0, result.output
        (root,) = roots
        output = result.stderr
        assert "--source-git: could not remove all of the temporary clone" in output
        assert f"delete this directory by hand: {root}" in output

    def test_a_clone_git_refused_exits_one_and_leaves_nothing(self):
        from automated_security_helper.cli.mcp.source_delivery import (
            GitCommandError,
        )

        roots = []

        def failing(url, ref, *, depth, destination):
            roots.append(Path(destination))
            raise GitCommandError("git clone failed (exit 128): no such repo", "x")

        with (
            patch(
                "automated_security_helper.cli.mcp.source_delivery.clone_remote_source",
                side_effect=failing,
            ),
            patch("automated_security_helper.cli.scan.run_ash_scan") as run,
        ):
            result = _scan("--source-git", URL)

        assert result.exit_code == 1
        assert "no such repo" in result.output
        assert run.call_count == 0
        assert roots and not roots[0].exists()

    def test_the_request_is_checked_once_by_the_command(self, tmp_path):
        # The command settles the request before anything is made, with the depth
        # the clone will use. The clone (``clone_remote_source``, replaced here) is the
        # one other place that applies the rules, and it is not a second check made by
        # the command: a request already refused never reaches it.
        def fake_clone(url, ref, *, depth, destination):
            source = Path(destination) / "source"
            source.mkdir()
            return source

        with patch.object(
            source_delivery,
            "validated_remote_clone_request",
            wraps=validated_remote_clone_request,
        ) as checked:
            result, _clone, _run = _scan_fs(
                tmp_path, {}, "--source-git", URL, "--git-ref", "v1", clone=fake_clone
            )

        assert result.exit_code == 0, result.output
        checked.assert_called_once_with(URL, "v1", 1)

    def test_the_help_does_not_promise_a_key_ssh_finds(self):
        # git runs with an ssh command that reads no identity file, no agent and no
        # configuration file (the environment row above), so a repository cannot be
        # read "by a key a non-interactive ssh finds", which the help used to say.
        text = _printed_help("scan", "fs")

        assert "a key a non-interactive ssh finds" not in text, text
        assert (
            "no ssh key, ssh agent, credential helper, proxy, or ssh or git "
            "configuration of yours reaches it" in text
        ), text
        assert "an ssh host must be in the system-wide known-hosts file" in text, text
