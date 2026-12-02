# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The pieces of the Terraform module source reader, one by one.

``test_checkov_module_sources_stay_in_the_checkout.py`` drives the whole check
through ``CheckovScanner``. These tests pin the parts that reader is built from,
each against what checkov and the HCL grammar it parses with do: the scanner that
makes the grammar's tokens, the value of a heredoc, the ``--skip-path`` test, the
base directory a relative source resolves from, which ``git::`` sources git reads
as a path on the host, which frameworks leave checkov running its Terraform runner,
the external modules folders and plan enrichment directories that are read as
roots of their own, and the repository top level a scan is bounded by.
"""

from __future__ import annotations

import errno
import os
import re
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config import sandbox_grants
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.plugin_modules.ash_builtin.scanners.checkov_scanner import (
    CheckovScanner,
    CheckovScannerConfig,
    CheckovScannerConfigOptions,
)
from automated_security_helper.utils.terraform_module_sources import (
    _CheckovSkipPaths,
    _heredoc_at,
    _local_git_source,
    _module_path,
    _Reader,
    _terraform_runs,
    _tokens,
    _Unreadable,
    module_source_refusal,
)
from tests.utils.helpers import mark_git_checkout

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(os.name == "nt", reason="POSIX paths"),
]

PluginContext.model_rebuild()


def _scanner(source: Path, output: Path, config: AshConfig) -> CheckovScanner:
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=config,
    )
    return CheckovScanner(
        context=context,
        config=CheckovScannerConfig(options=CheckovScannerConfigOptions()),
    )


def _refusal(target: Path, boundary: Path, boundary_text: str, **options):
    arguments = {
        "skip_values": [],
        "staged_files": None,
        "environment": {},
        "frameworks": [],
        "skip_frameworks": [],
        **options,
    }
    return module_source_refusal(
        target, boundary=boundary, boundary_text=boundary_text, **arguments
    )


def _module(path: Path, source: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'module "m" {{\n  source = "{source}"\n}}\n', encoding="utf-8")


def test_the_innermost_checkout_is_the_nearest_one(tmp_path):
    outer = tmp_path / "outer"
    inner = outer / "inner"
    deep = inner / "a" / "b"
    deep.mkdir(parents=True)
    mark_git_checkout(outer)
    (inner / ".git").write_text("gitdir: ../.git/modules/inner\n", encoding="utf-8")
    assert sandbox_grants.innermost_checkout(deep) == inner
    assert sandbox_grants.innermost_checkout(inner) == inner
    assert sandbox_grants.innermost_checkout(outer) == outer


def test_a_scan_with_no_checkout_is_bounded_by_the_scanned_directory(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(sandbox_grants, "innermost_checkout", lambda start: None)
    app = tmp_path / "app"
    _module(app / "main.tf", "../sibling")
    scanner = _scanner(app, tmp_path / "out", AshConfig())
    boundary, text = scanner._module_source_boundary(app, "source")
    assert boundary == Path(os.path.realpath(app))
    assert text == f"the scanned directory {boundary.as_posix()}"
    refusal = _refusal(app, boundary, text)
    assert refusal is not None
    assert "'../sibling'" in refusal
    assert f"outside {text}" in refusal
    _module(app / "main.tf", "./inside")
    assert _refusal(app, boundary, text) is None


def test_a_workspace_with_no_checkout_is_bounded_by_the_workspace(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(sandbox_grants, "innermost_checkout", lambda start: None)
    workspace = tmp_path / "workspace"
    project = workspace / "project"
    (workspace / "shared").mkdir(parents=True)
    project.mkdir()
    config = AshConfig()
    config._scanned_root = workspace
    scanner = _scanner(project, tmp_path / "out", config)
    _module(project / "main.tf", "../shared")
    boundary, text = scanner._module_source_boundary(project, "source")
    assert boundary == Path(os.path.realpath(workspace))
    assert text == f"the workspace at {boundary.as_posix()}"
    assert _refusal(project, boundary, text) is None
    _module(project / "main.tf", "../../sibling")
    refusal = _refusal(project, boundary, text)
    assert refusal is not None
    assert f"outside {text}" in refusal


def test_strings_heredocs_and_comments_tokenize_as_the_grammar_does():
    assert _tokens("# one\n// two\n/* three { */ a = 1\n") == [
        ("IDENT", "a"),
        ("=", "="),
        ("NUMBER", "1"),
    ]
    # An escaped quote, an interpolation holding a quoted brace, then the end.
    assert _tokens('x = "a\\"b ${f("}")} d"\n') == [
        ("IDENT", "x"),
        ("=", "="),
        ("STRING", 'a\\"b ${f("}")} d'),
    ]
    # A quoted span inside an interpolation has no escape: it ends at the first
    # quote after its own, so `"\"` is a whole span, the interpolation closes at the
    # `}` after it, and the string at the next quote. The rest of the line is a
    # comment.
    assert _tokens('x = "${"\\"}" # "\n') == [
        ("IDENT", "x"),
        ("=", "="),
        ("STRING", '${"\\"}'),
    ]
    # A `${` inside an interpolation opens a nested one, which holds any
    # characters but `}`, quotes included, and ends at the first `}`.
    assert _tokens('x = "${a ${b} c}"\n') == [
        ("IDENT", "x"),
        ("=", "="),
        ("STRING", "${a ${b} c}"),
    ]
    assert _tokens('x = "${a ${"} c}"\n') == [
        ("IDENT", "x"),
        ("=", "="),
        ("STRING", '${a ${"} c}'),
    ]
    # A heredoc ends right after its delimiter: the rest of that line is HCL.
    assert _tokens('x = <<EOT\nabc\nEOT module "m" { source = "a" }\n') == [
        ("IDENT", "x"),
        ("=", "="),
        ("HEREDOC", "abc"),
        ("IDENT", "module"),
        ("STRING", "m"),
        ("{", "{"),
        ("IDENT", "source"),
        ("=", "="),
        ("STRING", "a"),
        ("}", "}"),
    ]
    assert _tokens("k = <<-EOT\n    a\n      b\n    EOT\nz = 1\n") == [
        ("IDENT", "k"),
        ("=", "="),
        ("HEREDOC", "a\n  b"),
        ("IDENT", "z"),
        ("=", "="),
        ("NUMBER", "1"),
    ]
    # With no line break after the delimiter, `<` is an operator.
    assert _tokens("a = <<EOT x\n") == [
        ("IDENT", "a"),
        ("=", "="),
        ("<", "<"),
        ("<", "<"),
        ("IDENT", "EOT"),
        ("IDENT", "x"),
    ]
    assert _tokens("a == b && c => d :: e 1.5e+3 f-g\n") == [
        ("IDENT", "a"),
        ("==", "=="),
        ("IDENT", "b"),
        ("&&", "&&"),
        ("IDENT", "c"),
        ("=>", "=>"),
        ("IDENT", "d"),
        ("::", "::"),
        ("IDENT", "e"),
        ("NUMBER", "1.5e+3"),
        ("IDENT", "f-g"),
    ]


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('x = "abc', "an unterminated string"),
        ('x = "a\\\nb"', "a backslash at the end of a line inside a string"),
        ('x = "${a"', "an unterminated interpolation"),
        ('x = "${a ${b"', "an unterminated interpolation"),
        # With no `}` after the nested `${`, the scan stops there. A `}` earlier in
        # the text must not close it: the scan does not start over from the top.
        ('a = {}\nx = "${a ${b', "an unterminated interpolation"),
        ('x = "${"abc}"', "an unterminated interpolation"),
        ('x = "${}"', "an empty interpolation"),
        ('x = "${a ${}"', "an empty interpolation"),
        ("x = <<EOT\nabc\n", "an unterminated heredoc"),
        ("/* open", "an unterminated /* comment"),
    ],
)
def test_the_string_scanner_refuses_what_the_grammar_cannot_match(text, reason):
    with pytest.raises(_Unreadable) as raised:
        _tokens(text)
    assert raised.value.reason == reason


def test_a_heredoc_value_is_the_one_checkovs_transformer_gives():
    # The value ends at the last line break of the white space before the closing
    # delimiter, so blank lines before it stay. The token ends right after the
    # delimiter, before the line break that follows it.
    text = "<<EOT\none\n\n\nEOT\n"
    assert _heredoc_at(text, 0) == ("one\n\n", len(text) - 1)
    # `<<-` removes the fewest leading spaces of any line, a blank line included.
    text = "<<-EOT\n  a\n    b\n  EOT\n"
    assert _heredoc_at(text, 0) == ("a\n  b", len(text) - 1)
    text = "<<-EOT\n  a\n\n    b\n  EOT\n"
    assert _heredoc_at(text, 0) == ("  a\n\n    b", len(text) - 1)
    # The body has at least one character.
    with pytest.raises(_Unreadable):
        _heredoc_at("<<EOT\nEOT\n", 0)
    # So the first line of the body cannot close it, even when it starts with the
    # delimiter. The token ends right after the closing delimiter.
    text = "<<EOT\nEOTX\nEOT\n"
    assert _heredoc_at(text, 0) == ("EOTX", len(text) - 1)
    # A later line that only starts with the delimiter does close it: the grammar
    # asks for nothing after the delimiter.
    text = "<<EOT\nabc\nEOTX\nEOT\n"
    assert _heredoc_at(text, 0) == ("abc", len("<<EOT\nabc\nEOT"))


@pytest.mark.parametrize(
    "after",
    [
        pytest.param(' module "m" {}', id="a_block_on_the_same_line"),
        pytest.param(")", id="a_bracket"),
        pytest.param("X", id="a_letter"),
    ],
)
def test_a_heredoc_ends_right_after_its_delimiter_whatever_follows_it(after):
    # The grammar ends it at the first delimiter that follows a body character and
    # white space holding a line break. What follows the delimiter on that line is
    # HCL again, not part of the heredoc.
    head = "<<EOT\nabc\nEOT"
    assert _heredoc_at(f"{head}{after}\n", 0) == ("abc", len(head))
    head = "<<-EOT\n    abc\n    EOT"
    assert _heredoc_at(f"{head}{after}\n", 0) == ("abc", len(head))


@pytest.mark.parametrize(
    ("rest", "is_a_path"),
    [
        ("file:///srv/x", True),
        ("FILE:///srv/x", True),
        ("/srv/x", True),
        ("../x", True),
        ("github.com/o/r", True),
        ("C:\\x", True),
        ("https://github.com/o/r.git", False),
        ("ssh://git@example.com/o/r", False),
        ("git@example.com:o/x.git", False),
        ("host.example.com:o/x", False),
        # checkov's git loader removes every `git::`, so what follows the first one
        # is judged without the others: `git::git::../x` reaches git as `../x`.
        ("git::../x", True),
        ("git::/srv/x", True),
        ("git::file:///srv/x", True),
        ("git::https://github.com/o/r.git", False),
        ("git::git@example.com:o/x.git", False),
        ("https://example.com/git::x.git", False),
    ],
)
def test_the_local_git_forms(rest, is_a_path):
    assert _local_git_source(rest) is is_a_path


def test_skip_values_match_as_checkovs_filter_does():
    escaped = _CheckovSkipPaths([".venv/"])
    assert escaped.skips("/r/.venv/a.tf")
    assert not escaped.skips("/r/xvenv/a.tf")
    substring = _CheckovSkipPaths(["vendor/"])
    assert substring.skips("/r/vendor/a.tf")
    assert not substring.skips("/r/vendors/a.tf")
    # A value that does not compile is a substring only.
    broken = _CheckovSkipPaths(["a(b"])
    assert broken.skips("/r/a(b/a.tf")
    assert not broken.skips("/r/ab/a.tf")
    assert not _CheckovSkipPaths([]).skips("/r/a.tf")

    values = [
        "/[.]venv/",
        "^/r/skipped",
        "(?i)UPPER/",
        "x{2}",
        "foo|bar/",
        "a(b",
        "\\1bad",
        ".hidden",
    ]
    paths = [
        "/r/.venv/a.tf",
        "/r/xvenv/a.tf",
        "/r/skipped/a.tf",
        "/q/r/skipped/a.tf",
        "/r/upper/a.tf",
        "/r/UPPER/a.tf",
        "/r/axxb/a.tf",
        "/r/foo/a.tf",
        "/r/bar/a.tf",
        "/r/rebar/a.tf",
        "/r/a(b/a.tf",
        "/r/ab/a.tf",
        "/r/.hidden/a.tf",
        "/r/xhidden/a.tf",
        "/r/ok/a.tf",
        "/r/\\1bad/a.tf",
    ]

    def one_by_one(path: str) -> bool:
        for value in values:
            text = re.escape(value) if re.match(r"^\.[^\.]", value) else value
            try:
                if re.compile(text).search(path):
                    return True
            except re.error:
                pass
            if value in path:
                return True
        return False

    together = _CheckovSkipPaths(values)
    assert {path: together.skips(path) for path in paths} == {
        path: one_by_one(path) for path in paths
    }
    answers = {path for path in paths if together.skips(path)}
    assert "/r/ok/a.tf" not in answers
    assert "/q/r/skipped/a.tf" not in answers
    assert {"/r/.venv/a.tf", "/r/skipped/a.tf", "/r/UPPER/a.tf"} <= answers


def test_checkovs_base_directory_drops_a_resolved_module_suffix():
    # The suffix `[a/#/b]` is cut from the file's path first, so `../x` climbs from
    # `/r/s`, not from the file's own directory.
    assert _module_path("../x", "/r/s/[a/#/b]/main.tf", "/r/s/[a/#/b]") == "/r/x"
    # Greedy across several brackets, and only when a `#` is between a pair.
    nested = "/r/s/[a/#/b]/m/[c#d]"
    assert _module_path("./x", f"{nested}/main.tf", nested) == "/r/s/x"
    assert _module_path("./x", "/r/s#t/main.tf", "/r/s#t") == "/r/s#t/x"


def test_a_source_that_starts_with_the_calling_directory_is_used_as_written():
    current = "/r/env/prod"
    path = f"{current}/main.tf"
    through_a_link = f"{current}/l/../../outside"
    assert _module_path(through_a_link, path, current) == through_a_link
    # Any other absolute source is only normalized, and a remote one is not local.
    assert _module_path("/other/x/../y", path, current) == "/other/y"
    assert _module_path("hashicorp/consul/aws", path, current) is None
    assert _module_path("..", path, current) == "/r/env"


@pytest.mark.parametrize(
    ("frameworks", "skip_frameworks", "runs"),
    [
        # No framework is all of them, and `all` keeps checkov's whole runner list
        # less the skips, which may empty it: Terraform counts as running.
        pytest.param([], [], True, id="none_chosen"),
        pytest.param(["all"], [], True, id="all"),
        pytest.param(["all"], ["terraform"], True, id="all_less_terraform"),
        pytest.param(["all", "arm"], ["terraform"], True, id="all_beside_another"),
        pytest.param(["all"], ["sast"], True, id="all_less_sast"),
        # An explicit list less the skipped names.
        pytest.param(["terraform"], [], True, id="terraform"),
        pytest.param(["terraform,arm"], [], True, id="terraform_in_a_comma_list"),
        pytest.param(["arm", "terraform"], ["arm"], True, id="another_skipped"),
        pytest.param(["cloudformation"], [], False, id="another_framework"),
        pytest.param(["cloudformation"], ["terraform"], False, id="terraform_unnamed"),
        pytest.param(["terraform_json"], [], False, id="terraform_json_alone"),
        pytest.param(["terraform_plan"], [], False, id="plan_alone"),
        # Nothing left: checkov keeps every runner.
        pytest.param(["cloudformation"], ["cloudformation"], True, id="emptied"),
        pytest.param(["terraform"], ["terraform"], True, id="terraform_emptied"),
        # SAST names go with the SAST languages: skipping `sast` leaves none, so
        # every `sast*` name and `cdk` is dropped; otherwise they stay as `sast`.
        pytest.param(["sast_python"], [], False, id="sast_language"),
        pytest.param(["sast"], [], False, id="sast"),
        pytest.param(["cdk"], [], False, id="cdk"),
        pytest.param(["sast_python"], ["sast"], True, id="sast_language_less_sast"),
        pytest.param(["sast"], ["sast"], True, id="sast_less_sast"),
        pytest.param(["cdk"], ["sast"], True, id="cdk_less_sast"),
        pytest.param(["sast_python"], ["sast_python"], True, id="language_emptied"),
        pytest.param(
            ["sast_python", "sast_java"], ["sast_python"], False, id="another_language"
        ),
        pytest.param(
            ["cloudformation", "sast_python"], ["sast"], False, id="sast_dropped_beside"
        ),
        pytest.param(
            ["terraform", "sast_python"], ["sast"], True, id="terraform_beside_sast"
        ),
    ],
)
def test_terraform_runs_as_checkovs_framework_filter_leaves_its_runners(
    frameworks, skip_frameworks, runs
):
    assert _terraform_runs(frameworks, skip_frameworks) is runs


class _EntryWithNoReadableType:
    """A directory entry that is no link and no file for any question asked of it:
    the listing gave no type and the directory cannot be searched."""

    name = "main.tf"

    def is_symlink(self):
        raise PermissionError(13, "Permission denied")

    def is_file(self, *, follow_symlinks=True):
        raise PermissionError(13, "Permission denied")


def test_an_entry_whose_type_cannot_be_read_is_not_a_link(tmp_path):
    # checkov skips such an entry (its `is_file` test is wrapped in a try for OSError).
    reader = _Reader(str(tmp_path), tmp_path, "the test tree")
    entry = _EntryWithNoReadableType()
    assert reader._leaves(entry, str(tmp_path / "main.tf")) is False


def test_the_external_modules_folders_are_read_when_they_are_inside_the_target(
    tmp_path,
):
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    text = f"the git checkout at {checkout.as_posix()}"
    # In a hidden folder, which the walk of the target never enters. Five levels up
    # from the module's directory is tmp_path, outside the checkout.
    _module(target / ".ext" / "o" / "r" / "main.tf", "../../../../../outside")
    assert _refusal(target, checkout, text) is None
    named_by_the_config_file = _refusal(
        target, checkout, text, external_modules_folders=[".ext"]
    )
    assert named_by_the_config_file is not None
    assert "'.ext/o/r/main.tf'" in named_by_the_config_file
    assert "'../../../../../outside'" in named_by_the_config_file
    named_by_the_environment = _refusal(
        target, checkout, text, environment={"EXTERNAL_MODULES_DIR": ".ext"}
    )
    assert named_by_the_environment == named_by_the_config_file
    # Another folder holds the same module, and the name that reaches it leads out
    # of the target: the operator's own choice, which is not read, by a relative
    # name or an absolute one.
    other = tmp_path / "other"
    _module(other / "o" / "r" / "main.tf", "../../../../../outside")
    for name in ("../../other", other.as_posix()):
        assert _refusal(target, checkout, text, external_modules_folders=[name]) is None


@pytest.mark.parametrize("name", [".external_modules", "cache"])
@pytest.mark.parametrize(
    "leads_to",
    [
        pytest.param("repo/shared", id="into_another_part_of_the_checkout"),
        pytest.param("elsewhere", id="out_of_the_checkout"),
    ],
)
def test_an_external_modules_folder_that_is_a_link_out_of_the_target_is_refused(
    tmp_path, name, leads_to
):
    # The repository holds the link, so the name is no operator's choice even when
    # the operator wrote it: checkov joins the name to the directory it scans and
    # follows the link. A name written outside the target is another matter (above).
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    target.mkdir()
    text = f"the git checkout at {checkout.as_posix()}"
    destination = tmp_path / leads_to
    destination.mkdir(parents=True)
    (target / name).symlink_to(destination, target_is_directory=True)
    named = [] if name == ".external_modules" else [name]
    refusal = _refusal(target, checkout, text, external_modules_folders=named)
    assert refusal is not None
    assert f"'{name}': the external modules folder resolves to" in refusal
    assert os.path.realpath(destination) in refusal


def test_a_directory_link_below_the_external_modules_folder_is_entered(tmp_path):
    # checkov reaches a module directory below the folder by joining its path, and
    # follows links on the way. The link leads inside the checkout and outside the
    # scanned directory, so only the link reaches the module's files.
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    text = f"the git checkout at {checkout.as_posix()}"
    outside = tmp_path / "outside"
    _module(checkout / "shared" / "o" / "r" / "main.tf", outside.as_posix())
    folder = target / ".external_modules"
    folder.mkdir(parents=True)
    (folder / "github.com").symlink_to(checkout / "shared", target_is_directory=True)
    refusal = _refusal(target, checkout, text)
    assert refusal is not None
    assert "'.external_modules/github.com/o/r/main.tf'" in refusal
    assert f"outside {text}" in refusal


def test_a_directory_link_that_leaves_the_checkout_is_refused(tmp_path):
    # The same link leading outside the checkout is refused by name: ASH reads
    # nothing there, and checkov would.
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    text = f"the git checkout at {checkout.as_posix()}"
    elsewhere = tmp_path / "elsewhere"
    _module(elsewhere / "o" / "r" / "main.tf", "./inside")
    folder = target / ".external_modules"
    folder.mkdir(parents=True)
    (folder / "github.com").symlink_to(elsewhere, target_is_directory=True)
    refusal = _refusal(target, checkout, text)
    assert refusal is not None
    assert "'.external_modules/github.com': a link to a directory outside" in refusal
    assert f"outside {text}" in refusal


def test_a_directory_reached_by_two_links_is_read_once(tmp_path, monkeypatch):
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    text = f"the git checkout at {checkout.as_posix()}"
    shared = checkout / "shared"
    shared.mkdir(parents=True)
    (shared / "main.tf").write_text("", encoding="utf-8")
    folder = target / ".external_modules"
    folder.mkdir(parents=True)
    # Two links to one directory, and a link back to the folder itself.
    for name in ("a", "b"):
        (folder / name).symlink_to(shared, target_is_directory=True)
    (folder / "loop").symlink_to(folder, target_is_directory=True)
    read = []
    check_file = _Reader.check_file

    def counting(self, path, current, depth):
        read.append(os.path.realpath(path))
        check_file(self, path, current, depth)

    monkeypatch.setattr(_Reader, "check_file", counting)
    assert _refusal(target, checkout, text) is None
    assert read == [os.path.realpath(shared / "main.tf")]


@pytest.mark.parametrize(
    "unlisted",
    [
        pytest.param(".external_modules", id="the_folder"),
        pytest.param(".external_modules/github.com", id="a_directory_below_it"),
    ],
)
def test_a_directory_that_cannot_be_listed_is_refused(tmp_path, unlisted):
    if os.geteuid() == 0:
        pytest.skip("root lists any directory")
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    text = f"the git checkout at {checkout.as_posix()}"
    _module(target / ".external_modules" / "github.com" / "o" / "main.tf", "./x")
    directory = target / unlisted
    # The owner may search a directory it cannot read. checkov reaches a module
    # below it by its path, and ASH cannot list what the directory holds.
    directory.chmod(0o311)
    try:
        refusal = _refusal(target, checkout, text)
    finally:
        directory.chmod(0o755)
    assert refusal is not None
    assert f"'{unlisted}'" in refusal
    assert "cannot be listed" in refusal


class _EntryWhoseTypeProbeFails:
    """A directory entry the folder walk cannot type, because the listing gave no
    type for it and the probe that needs one raises ``error``. ``kind`` says which
    probes: ``unknown``, all of them; ``own``, the one for the entry itself;
    ``target``, the one for what a link names (the listing did say it is a link)."""

    name = "github.com"

    def __init__(self, error: OSError, kind: str) -> None:
        self._error = error
        self._kind = kind

    def is_symlink(self) -> bool:
        if self._kind == "unknown":
            raise self._error
        return self._kind == "target"

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        if self._kind == "target" and not follow_symlinks:
            return False
        raise self._error


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        pytest.param(
            PermissionError(errno.EACCES, "Permission denied"),
            "unknown",
            id="nothing_is_known_of_the_entry",
        ),
        pytest.param(
            PermissionError(errno.EACCES, "Permission denied"),
            "own",
            id="the_probe_of_the_entry_itself_fails",
        ),
        pytest.param(
            PermissionError(errno.EACCES, "Permission denied"),
            "target",
            id="a_link_whose_target_cannot_be_searched",
        ),
        pytest.param(
            OSError(errno.EIO, "Input/output error"),
            "target",
            id="a_link_whose_target_cannot_be_read",
        ),
    ],
)
def test_an_entry_of_the_external_modules_folder_whose_type_cannot_be_read_is_refused(
    tmp_path, monkeypatch, error, kind
):
    # The entry may be a directory, or a link to one, and checkov reaches the
    # modules below the folder by their paths: the walk cannot pass over what it
    # cannot type.
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    text = f"the git checkout at {checkout.as_posix()}"
    (target / ".external_modules").mkdir(parents=True)
    entry = _EntryWhoseTypeProbeFails(error, kind)
    monkeypatch.setattr(
        "automated_security_helper.utils.terraform_module_sources._entries",
        lambda directory: [entry],
    )
    refusal = _refusal(target, checkout, text)
    assert refusal is not None
    assert "'.external_modules/github.com': its type cannot be read" in refusal
    assert f"({error.strerror})" in refusal
    assert "the external modules folder '.external_modules'" in refusal


def test_a_link_below_a_folder_that_cannot_be_searched_is_refused(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root searches any directory")
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    text = f"the git checkout at {checkout.as_posix()}"
    (checkout / "shared").mkdir(parents=True)
    folder = target / ".external_modules"
    folder.mkdir(parents=True)
    (folder / "github.com").symlink_to(checkout / "shared", target_is_directory=True)
    # The owner may list a directory it cannot search. The listing says that the
    # entry is a link and not where it leads, which takes the right to search.
    folder.chmod(0o444)
    try:
        refusal = _refusal(target, checkout, text)
    finally:
        folder.chmod(0o755)
    assert refusal is not None
    assert "'.external_modules/github.com': its type cannot be read" in refusal
    assert "(Permission denied)" in refusal


@pytest.mark.parametrize(
    ("files", "links"),
    [
        pytest.param([], {"a": "b", "b": "a"}, id="a_loop"),
        pytest.param(["file"], {"link": "file/below"}, id="a_name_through_a_file"),
        pytest.param([], {"link": "gone"}, id="a_vanished_target"),
    ],
)
def test_a_link_that_leads_nowhere_below_the_external_modules_folder_is_no_directory(
    tmp_path, files, links
):
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    target = checkout / "app"
    text = f"the git checkout at {checkout.as_posix()}"
    folder = target / ".external_modules"
    folder.mkdir(parents=True)
    for name in files:
        (folder / name).write_text("", encoding="utf-8")
    for name, destination in links.items():
        (folder / name).symlink_to(folder / destination)
    # No path through such a link resolves, for ASH or for checkov, so there is
    # nothing below it to read and nothing to refuse.
    assert _refusal(target, checkout, text) is None


def test_a_plan_enrichment_directory_is_read_whatever_the_frameworks_and_skip_values(
    tmp_path,
):
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    app = checkout / "app"
    app.mkdir()
    text = f"the git checkout at {checkout.as_posix()}"
    # A skip value keeps the walk of a target out of `venv/`. checkov's Terraform
    # parser gets none for a plan enrichment directory, so it reads the file.
    _module(checkout / "venv" / "main.tf", "../../outside")
    for frameworks in ([], ["terraform_plan"], ["cloudformation"]):
        options = {"skip_values": ["/venv/"], "frameworks": frameworks}
        assert _refusal(app, checkout, text, **options) is None
        refusal = _refusal(
            app,
            checkout,
            text,
            plan_enrichment_directories=[checkout.as_posix()],
            **options,
        )
        assert refusal is not None
        assert "repo-root-for-plan-enrichment" in refusal
        assert "'venv/main.tf'" in refusal
        assert f"outside {text}" in refusal


def test_a_plan_enrichment_directory_outside_the_boundary_or_missing_is_not_read(
    tmp_path,
):
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    app = checkout / "app"
    app.mkdir()
    text = f"the git checkout at {checkout.as_posix()}"
    elsewhere = tmp_path / "elsewhere"
    _module(elsewhere / "main.tf", "../../../outside")
    for directory in (elsewhere, tmp_path / "missing"):
        refusal = _refusal(
            app, checkout, text, plan_enrichment_directories=[directory.as_posix()]
        )
        assert refusal is None


def test_a_plan_enrichment_link_out_of_the_boundary_is_refused(tmp_path):
    # The directory is named inside the checkout, but the repository holds it as a
    # link that leads out, and checkov parses where it leads.
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    app = checkout / "app"
    app.mkdir()
    text = f"the git checkout at {checkout.as_posix()}"
    elsewhere = tmp_path / "elsewhere"
    _module(elsewhere / "main.tf", "../../../outside")
    plans = checkout / "plans"
    plans.symlink_to(elsewhere, target_is_directory=True)
    refusal = _refusal(
        app, checkout, text, plan_enrichment_directories=[plans.as_posix()]
    )
    assert refusal is not None
    assert "repo-root-for-plan-enrichment" in refusal
    assert f"it resolves to '{os.path.realpath(elsewhere)}', outside {text}" in refusal


def test_a_plan_enrichment_directory_is_read_with_its_external_modules_folders(
    tmp_path,
):
    checkout = tmp_path / "repo"
    mark_git_checkout(checkout)
    app = checkout / "app"
    app.mkdir()
    text = f"the git checkout at {checkout.as_posix()}"
    # Four levels up from the module's directory is tmp_path.
    _module(checkout / ".ext" / "o" / "r" / "main.tf", "../../../../outside")
    options = {"plan_enrichment_directories": [checkout.as_posix()]}
    assert _refusal(app, checkout, text, **options) is None
    refusal = _refusal(
        app, checkout, text, external_modules_folders=[".ext"], **options
    )
    assert refusal is not None
    assert "'.ext/o/r/main.tf'" in refusal
