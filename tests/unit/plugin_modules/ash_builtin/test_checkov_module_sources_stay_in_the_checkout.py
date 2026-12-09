# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""checkov is not run on a Terraform module source that leaves the repository.

checkov reads the ``.tf`` and ``.hcl`` files of the directory a top-level
``module`` block's ``source`` names, and of the module sources in those, with no
``--skip-path`` applied inside a module directory. ``CheckovScanner._execute_scan``
reads those sources first and refuses the target when one resolves outside the
repository's top level: the nearest git checkout holding the scanned directory
(the workspace root or the scanned directory when no checkout holds it, the
converted files for a converted target). A source inside the checkout, such as a
monorepo's shared module directory above the scanned directory, runs as before.
The Terraform files below the external modules folder, and the directories a
checkov config file names for ``repo-root-for-plan-enrichment``, are read the same
way.

Every test drives ``_execute_scan`` with no checkov run. A refusal test fails
where the scanner reads no module source, with "DID NOT RAISE"; a keep test reads
the argument list the scan returns, so it fails when a source inside the
repository is refused.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import List, Optional

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugin_modules.ash_builtin.scanners.checkov_scanner import (
    CheckovScanner,
    CheckovScannerConfig,
    CheckovScannerConfigOptions,
)
from tests.utils.helpers import mark_git_checkout

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(os.name == "nt", reason="POSIX paths"),
]

PluginContext.model_rebuild()

REPO_ROOT = Path(__file__).resolve().parents[4]

#: What checkov reads from its environment that decides which files it loads.
_CHECKOV_VARIABLES = (
    "CKV_IGNORED_DIRECTORIES",
    "CKV_IGNORE_HIDDEN_DIRECTORIES",
    "CHECKOV_EXPERIMENTAL_TERRAFORM_MANAGED_MODULES",
    "DOWNLOAD_EXTERNAL_MODULES",
    "EXTERNAL_MODULES_DIR",
)


@pytest.fixture(autouse=True)
def _checkov_environment(monkeypatch):
    for name in _CHECKOV_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def _scanner(source: Path, output: Path, **opts) -> CheckovScanner:
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=AshConfig(),
    )
    return CheckovScanner(
        context=context,
        config=CheckovScannerConfig(options=CheckovScannerConfigOptions(**opts)),
    )


def _write(path: Path, text: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _block(source: str) -> str:
    return f'module "m" {{\n  source = "{source}"\n}}\n'


def _operator_config(tmp_path: Path, text: str) -> str:
    """The path of a checkov config file the operator keeps outside the checkout.

    Passed as the ``config_file`` option, ASH hands it to checkov and reads the
    values it holds, as it does a config file outside the scanned tree.
    """
    return _write(tmp_path / "operator" / ".checkov.yaml", text).as_posix()


def _enrichment_config(
    tmp_path: Path, *names: str, key: str = "repo-root-for-plan-enrichment"
) -> str:
    """A config file outside the checkout that names plan enrichment directories.

    A JSON string is a YAML string, so each name is quoted with ``json.dumps``. One
    name is written as a string and several as a list.
    """
    if len(names) == 1:
        return _operator_config(tmp_path, f"{key}: {json.dumps(names[0])}\n")
    items = "".join(f"  - {json.dumps(name)}\n" for name in names)
    return _operator_config(tmp_path, f"{key}:\n{items}")


def _checkout(tmp_path: Path) -> Path:
    """``tmp_path/repo``, a git checkout, with ``tmp_path/outside/main.tf`` beside it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    mark_git_checkout(repo)
    _write(tmp_path / "outside" / "main.tf")
    return repo


def _argv(
    tmp_path: Path,
    target: Path,
    target_type: str = "source",
    staged: Optional[List[Path]] = None,
    output: Optional[Path] = None,
    **options,
) -> List[str]:
    scanner = _scanner(target, output or tmp_path / "out", **options)
    scanner._staged_scan_files = staged
    argv, _results_file, _environment = scanner._execute_scan(target, target_type, [])
    return argv


def _refusal(tmp_path: Path, target: Path, **kwargs) -> str:
    """The text of the refusal a scan of ``target`` raises."""
    with pytest.raises(ScannerError) as raised:
        _argv(tmp_path, target, **kwargs)
    message = str(raised.value)
    assert message.startswith(f"Not running checkov on {target.as_posix()}: ")
    return message


def _runs(tmp_path: Path, target: Path, **kwargs) -> None:
    """The scan of ``target`` is not refused: checkov is handed the directory."""
    argv = _argv(tmp_path, target, **kwargs)
    assert f"--directory={target.as_posix()}" in argv


def test_a_source_that_climbs_out_of_the_checkout_is_refused(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block("../../outside"))
    message = _refusal(tmp_path, repo / "app")
    assert "'main.tf'" in message
    assert "'../../outside'" in message
    assert "the git checkout at" in message
    assert repo.as_posix() in message


def test_a_source_in_a_parent_directory_inside_the_checkout_runs(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "modules" / "x" / "main.tf")
    _write(repo / "app" / "main.tf", _block("../modules/x"))
    _runs(tmp_path, repo / "app")


def test_a_source_inside_the_scanned_directory_runs(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "modules" / "x" / "main.tf")
    _write(repo / "app" / "main.tf", _block("./modules/x"))
    _runs(tmp_path, repo / "app")


def test_a_source_naming_the_checkout_itself_runs(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block("../"))
    _runs(tmp_path, repo / "app")


def test_a_source_outside_that_does_not_exist_is_refused(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block("../../missing"))
    assert "'../../missing'" in _refusal(tmp_path, repo / "app")


def test_an_absolute_source_outside_the_checkout_is_refused(tmp_path):
    repo = _checkout(tmp_path)
    outside = tmp_path / "outside"
    _write(repo / "app" / "main.tf", _block(outside.as_posix()))
    message = _refusal(tmp_path, repo / "app")
    assert repr(outside.as_posix()) in message


def test_an_absolute_source_through_a_link_is_judged_where_the_link_leads(tmp_path):
    repo = _checkout(tmp_path)
    (repo / "x").mkdir()
    (repo / "env" / "prod").mkdir(parents=True)
    (repo / "env" / "prod" / "l").symlink_to(repo / "x")
    # Written out, `l/..` is `env/prod`, which is inside; the link leads to `x`, so
    # `l/../..` is the checkout, and `l/../../outside` is beside it.
    source = f"{repo.as_posix()}/env/prod/l/../../outside"
    _write(repo / "env" / "prod" / "main.tf", _block(source))
    message = _refusal(tmp_path, repo)
    assert repr((tmp_path / "outside").as_posix()) in message


def test_a_relative_source_resolves_from_checkovs_base_directory(tmp_path):
    repo = _checkout(tmp_path)
    # checkov cuts a module-dependency suffix (`[a/#/b]`) from the file's path
    # before it takes the directory, so `../../../x` climbs from `s`, out of the
    # checkout. From the file's own directory it would stop at `s/x`, inside it.
    _write(repo / "s" / "[a" / "#" / "b]" / "main.tf", _block("../../../x"))
    message = _refusal(tmp_path, repo)
    assert "'../../../x'" in message
    assert repr(tmp_path.parent.joinpath("x").as_posix()) in message


def test_a_directory_link_as_a_source_is_judged_where_it_leads(tmp_path):
    repo = _checkout(tmp_path)
    (repo / "app").mkdir()
    (repo / "app" / "l").symlink_to(tmp_path / "outside")
    _write(repo / "app" / "main.tf", _block("./l"))
    message = _refusal(tmp_path, repo / "app")
    assert repr((tmp_path / "outside").as_posix()) in message


def test_a_nested_source_that_climbs_out_is_refused(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block("../modules/a"))
    _write(repo / "modules" / "a" / "main.tf", _block("../../../outside"))
    message = _refusal(tmp_path, repo / "app")
    assert (repo / "modules" / "a" / "main.tf").as_posix() in message


def _module_directory_with_a_link(tmp_path: Path, link_name: str) -> Path:
    """A checkout where ``app`` names ``modules/m``, which holds a link out of it."""
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block("../modules/m"))
    _write(repo / "modules" / "m" / "main.tf")
    secret = _write(tmp_path / "secret.tf")
    (repo / "modules" / "m" / link_name).symlink_to(secret)
    return repo


def test_a_link_out_of_the_checkout_in_a_module_directory_is_refused(tmp_path):
    repo = _module_directory_with_a_link(tmp_path, "evil.tf")
    message = _refusal(tmp_path, repo / "app")
    assert "a link to a file outside the git checkout at" in message
    assert "evil.tf" in message


def test_a_link_in_a_module_directory_inside_the_target_is_refused_too(tmp_path):
    # With the checkout as the target, the walk is told to skip the link, which
    # keeps the walk from reading it; a module source still reaches it, and no
    # --skip-path applies in a module directory.
    repo = _module_directory_with_a_link(tmp_path, "evil.tf")
    message = _refusal(tmp_path, repo)
    assert "a link to a file outside the git checkout at" in message
    assert "evil.tf" in message


def test_a_variable_file_link_in_a_module_directory_is_refused(tmp_path):
    repo = _module_directory_with_a_link(tmp_path, "terraform.tfvars")
    message = _refusal(tmp_path, repo / "app")
    assert "a link to a file outside the git checkout at" in message
    assert "terraform.tfvars" in message


#: A JSON escape that decodes to the letter m, so a key spells ``module`` with it.
_JSON_M = "\\" + "u006d"
#: An HCL escape that decodes to a dot.
_HCL_DOT = "\\" + "u002E"


@pytest.mark.parametrize(
    ("name", "text"),
    [
        pytest.param("x.hcl", _block("../../outside"), id="hcl"),
        pytest.param(
            "main.tf.json",
            json.dumps({"module": {"m": {"source": "../../outside"}}}),
            id="tf_json",
        ),
        pytest.param(
            "main.tf.json",
            '{"' + _JSON_M + 'odule": {"m": {"source": "../../outside"}}}',
            id="tf_json_escaped_key",
        ),
    ],
)
def test_sources_in_hcl_and_tf_json_files_are_checked(tmp_path, name, text):
    repo = _checkout(tmp_path)
    _write(repo / "app" / name, text)
    assert "'../../outside'" in _refusal(tmp_path, repo / "app")


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            'module "m" {\n  source = <<EOT\n../../outside\nEOT\n}\n', id="heredoc"
        ),
        pytest.param(
            'module "m" {\n  source = <<-EOT\n    ../../outside\n  EOT\n}\n', id="trim"
        ),
        pytest.param('module "m" {\n  source = ("../../outside")\n}\n', id="paren"),
        pytest.param(
            _block(f"{_HCL_DOT}{_HCL_DOT}/{_HCL_DOT}{_HCL_DOT}/outside"), id="unicode"
        ),
    ],
)
def test_heredoc_parenthesized_and_escaped_sources_are_checked(tmp_path, text):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", text)
    message = _refusal(tmp_path, repo / "app")
    assert repr((tmp_path / "outside").as_posix()) in message


def test_a_module_attribute_with_a_list_source_is_checked(tmp_path):
    repo = _checkout(tmp_path)
    _write(
        repo / "app" / "main.tf",
        'module = { m = { source = ["../../outside"] } }\n',
    )
    assert "'../../outside'" in _refusal(tmp_path, repo / "app")


def test_a_source_after_comments_in_the_block_is_checked(tmp_path):
    repo = _checkout(tmp_path)
    text = (
        'module "m" {\n'
        '  # a "quoted" comment with a { brace\n'
        "  /* { */\n"
        '  source = "../../outside" // c\n'
        "}\n"
    )
    _write(repo / "app" / "main.tf", text)
    assert "'../../outside'" in _refusal(tmp_path, repo / "app")


def test_an_expression_ending_in_a_name_does_not_hide_the_next_block(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", "x = a ? b : c\n" + _block("../../outside"))
    assert "'../../outside'" in _refusal(tmp_path, repo / "app")


def test_a_heredoc_ends_at_its_delimiter_whatever_follows_it(tmp_path):
    # The grammar ends a heredoc right after its delimiter, so the module block on
    # the closing line is code. Read as ending only where a line break follows the
    # delimiter, the first heredoc runs to the last line and swallows the block.
    repo = _checkout(tmp_path)
    text = (
        "x = <<EOT\n"
        "abc\n"
        'EOT module "m" { source = "../../outside" }\n'
        "y = <<EOT\n"
        "z\n"
        "EOT\n"
    )
    _write(repo / "app" / "main.tf", text)
    assert "'../../outside'" in _refusal(tmp_path, repo / "app")


def test_a_quoted_span_in_an_interpolation_has_no_escape(tmp_path):
    # The span `"\"` ends at its second quote, so the string ends after the `}` and
    # the rest of the first line is a comment. With the backslash taken as an
    # escape, the string runs on through the module block and swallows it.
    repo = _checkout(tmp_path)
    text = (
        'x = "${"\\"}" # "\n'
        'module "m" {\n'
        '  source = "../../outside"\n'
        "}\n"
        'y = "a" # "}"\n'
    )
    _write(repo / "app" / "main.tf", text)
    assert "'../../outside'" in _refusal(tmp_path, repo / "app")


#: A string holding a nested interpolation, which the grammar ends at its first `}`.
#: The second holds a quote there. A scan that reads the nested `${` as plain text
#: takes that quote for the start of a span that runs on through the module block.
_NESTED = pytest.mark.parametrize(
    "string",
    [
        pytest.param('"${a ${b} c}"', id="plain"),
        pytest.param('"${a ${"} c}"', id="holding_a_quote"),
    ],
)


@_NESTED
def test_a_nested_interpolation_does_not_hide_the_next_block(tmp_path, string):
    repo = _checkout(tmp_path)
    text = f"x = {string}\n" + _block("../../outside")
    _write(repo / "app" / "main.tf", text)
    assert "'../../outside'" in _refusal(tmp_path, repo / "app")


@_NESTED
def test_a_nested_interpolation_is_not_an_unreadable_file(tmp_path, string):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "modules" / "x" / "main.tf")
    text = f"x = {string}\n" + _block("./modules/x")
    _write(repo / "app" / "main.tf", text)
    _runs(tmp_path, repo / "app")


def test_commented_out_and_quoted_module_blocks_are_not_read(tmp_path):
    repo = _checkout(tmp_path)
    module = 'module "m" { source = "../../outside" }'
    quoted = module.replace('"', '\\"')
    text = f'# {module}\n/* {module} */\nx = "{quoted}"\ny = <<EOT\n{module}\nEOT\n'
    _write(repo / "app" / "main.tf", text)
    _runs(tmp_path, repo / "app")


def test_source_attributes_outside_module_blocks_are_not_module_sources(tmp_path):
    repo = _checkout(tmp_path)
    text = (
        "terraform {\n"
        "  required_providers {\n"
        '    aws = { source = "hashicorp/aws" }\n'
        "  }\n"
        '  source = "../../../x//y"\n'
        "}\n"
        'resource "aws_s3_object" "o" {\n'
        '  source = "/tmp/x.zip"\n'
        "}\n"
        'resource "aws_cloudwatch_event_rule" "r" {\n'
        '  source = ["aws.codebuild"]\n'
        '  module "nested" { source = "../../outside" }\n'
        "}\n"
        'source "amazon-ebs" "x" {}\n'
        'module "a" "b" {\n'
        '  source = "../../outside"\n'
        "}\n"
    )
    _write(repo / "app" / "main.tf", text)
    _runs(tmp_path, repo / "app")


def test_remote_sources_are_left_to_checkov(tmp_path):
    repo = _checkout(tmp_path)
    sources = [
        "hashicorp/consul/aws",
        "git::https://example.com/x.git",
        "git::git@example.com:o/x.git",
        "github.com/o/x",
        "s3::https://b.s3.amazonaws.com/x.zip",
    ]
    text = "".join(
        f'module "m{number}" {{\n  source = "{source}"\n}}\n'
        for number, source in enumerate(sources)
    )
    _write(repo / "app" / "main.tf", text)
    _runs(tmp_path, repo / "app")


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("git::file:///srv/x", id="file"),
        pytest.param("git::/srv/x", id="absolute"),
        pytest.param("git::../x", id="relative"),
        pytest.param("git::github.com/o/x", id="host_name_without_scheme"),
        pytest.param("git::git::../x", id="git_written_twice"),
    ],
)
def test_a_git_source_that_is_a_path_on_this_host_is_refused(tmp_path, source):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block(source))
    message = _refusal(tmp_path, repo / "app")
    expected = f"the module source '{source}' is a git source that git reads as a path"
    assert expected in message


def test_dot_sources_are_not_followed(tmp_path):
    repo = _checkout(tmp_path)
    text = 'module "a" {\n  source = "./"\n}\n' + 'module "b" {\n  source = "."\n}\n'
    _write(repo / "app" / "main.tf", text)
    _runs(tmp_path, repo / "app")


_VENDOR_SKIP = [IgnorePathWithReason(path="vendor/", reason="a vendored tree")]


def test_a_file_the_skip_path_covers_is_not_read(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "vendor" / "main.tf", _block("../../outside"))
    _runs(tmp_path, repo, skip_path=_VENDOR_SKIP)


def test_a_skipped_directory_reached_as_a_module_is_read(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "vendor" / "main.tf", _block("../../outside"))
    _write(repo / "app" / "main.tf", _block("../vendor"))
    message = _refusal(tmp_path, repo, skip_path=_VENDOR_SKIP)
    assert "'vendor/main.tf'" in message


def test_a_target_below_a_venv_directory_has_its_module_sources_checked(tmp_path):
    """A target below a directory named venv still has its module sources checked."""
    repo = _checkout(tmp_path)
    _write(repo / "venv" / "app" / "main.tf", _block("../../../outside"))
    message = _refusal(tmp_path, repo / "venv" / "app")
    assert "'main.tf'" in message
    assert "'../../../outside'" in message
    assert "the git checkout at" in message
    assert repo.as_posix() in message


@pytest.mark.parametrize(
    ("setting", "refused"),
    [pytest.param(None, False, id="default"), pytest.param("false", True, id="false")],
)
def test_a_hidden_directory_follows_checkovs_hidden_setting(
    tmp_path, monkeypatch, setting, refused
):
    repo = _checkout(tmp_path)
    _write(repo / ".hidden" / "main.tf", _block("../../outside"))
    if setting is not None:
        monkeypatch.setenv("CKV_IGNORE_HIDDEN_DIRECTORIES", setting)
    if refused:
        assert "'.hidden/main.tf'" in _refusal(tmp_path, repo)
    else:
        _runs(tmp_path, repo)


@pytest.mark.parametrize(
    "options",
    [
        pytest.param({"frameworks": ["cloudformation"]}, id="cloudformation"),
        pytest.param({"frameworks": ["terraform_json"]}, id="terraform_json"),
        pytest.param({"frameworks": ["terraform_plan"]}, id="terraform_plan"),
    ],
)
def test_no_module_source_is_read_without_the_terraform_framework(tmp_path, options):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block("../../outside"))
    _runs(tmp_path, repo / "app", **options)
    # The tree is kept because Terraform does not run, not because nothing is read:
    # with the Terraform framework among the others, the same tree is refused.
    frameworks = [*options["frameworks"], "terraform"]
    message = _refusal(tmp_path, repo / "app", frameworks=frameworks)
    assert "'../../outside'" in message


def test_all_with_terraform_skipped_is_read_as_a_run_of_terraform(tmp_path):
    # With `all`, checkov keeps its runner list less the skipped names, and ASH
    # cannot tell whether the skips leave that list empty, in which case checkov
    # keeps every runner. The sources are read.
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block("../../outside"))
    message = _refusal(tmp_path, repo / "app", skip_frameworks=["terraform"])
    assert "'../../outside'" in message


def test_a_sast_framework_whose_sast_is_skipped_leaves_every_runner_running(tmp_path):
    # `sast` skipped leaves checkov no SAST language, so it drops `sast_python` from
    # the frameworks it was given, ends with none, and keeps every runner.
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", _block("../../outside"))
    message = _refusal(
        tmp_path, repo / "app", frameworks=["sast_python"], skip_frameworks=["sast"]
    )
    assert "'../../outside'" in message


def test_a_converted_target_is_bounded_by_the_converted_files(tmp_path):
    # The default output directory is inside the source checkout, so a source
    # that climbs from the converted files into the checkout would be inside it.
    repo = _checkout(tmp_path)
    output = repo / ".ash" / "ash_output"
    work_dir = output / "converted"
    _write(work_dir / "a" / "main.tf", _block("../../../../modules"))
    _write(repo / "modules" / "main.tf")
    message = _refusal(tmp_path, work_dir, target_type="converted", output=output)
    assert "the converted files at" in message
    assert work_dir.as_posix() in message


@pytest.mark.parametrize(
    ("staged", "holder", "refused"),
    [
        pytest.param("app/main.tf", "app/main.tf", True, id="staged"),
        pytest.param("app/ok.tf", "other/main.tf", False, id="unstaged"),
    ],
)
def test_staged_files_are_checked_and_the_rest_is_not(
    tmp_path, staged, holder, refused
):
    repo = _checkout(tmp_path)
    _write(repo / holder, _block("../../outside"))
    staged_file = repo / staged
    if not staged_file.exists():
        _write(staged_file)
    if refused:
        message = _refusal(tmp_path, repo, staged=[staged_file])
        assert "'app/main.tf'" in message
    else:
        argv = _argv(tmp_path, repo, staged=[staged_file])
        assert argv[argv.index("--file") + 1] == staged_file.as_posix()


@pytest.mark.parametrize(
    ("setting", "refused"),
    [
        pytest.param("true", True, id="true"),
        pytest.param(None, False, id="unset"),
        pytest.param("false", False, id="false"),
    ],
)
def test_managed_module_directories_follow_checkovs_switch(
    tmp_path, monkeypatch, setting, refused
):
    repo = _checkout(tmp_path)
    listing = {"Modules": [{"Key": "m", "Source": "s", "Dir": "x/../../../outside"}]}
    _write(repo / ".terraform" / "modules" / "modules.json", json.dumps(listing))
    if setting is not None:
        monkeypatch.setenv("CHECKOV_EXPERIMENTAL_TERRAFORM_MANAGED_MODULES", setting)
    if refused:
        message = _refusal(tmp_path, repo)
        assert "'.terraform/modules/modules.json'" in message
    else:
        _runs(tmp_path, repo)


#: Where checkov puts a module it downloaded: below the external modules folder.
_DOWNLOADED = Path(".external_modules") / "github.com" / "o" / "r" / "latest"


def test_the_external_modules_folder_is_read(tmp_path):
    # With module downloads on, checkov uses a module already below the folder and
    # follows the local sources in its files. The folder is a hidden name, which
    # the walk of the scanned directory never enters.
    repo = _checkout(tmp_path)
    _write(repo / "main.tf", _block("git::https://github.com/o/r.git"))
    # Six levels up from the module's directory is tmp_path.
    _write(repo / _DOWNLOADED / "main.tf", _block("../../../../../../outside"))
    message = _refusal(tmp_path, repo)
    assert "'.external_modules/github.com/o/r/latest/main.tf'" in message
    assert "'../../../../../../outside'" in message


def test_a_module_below_the_external_modules_folder_that_stays_inside_runs(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "main.tf", _block("git::https://github.com/o/r.git"))
    _write(repo / _DOWNLOADED / "modules" / "vpc" / "main.tf")
    _write(repo / _DOWNLOADED / "main.tf", _block("./modules/vpc"))
    _runs(tmp_path, repo)
    # The module is kept because its source stays inside, not because the modules
    # below the folder go unjudged: with a source that leaves, it is refused.
    _write(repo / _DOWNLOADED / "main.tf", _block("../../../../../../outside"))
    assert "'../../../../../../outside'" in _refusal(tmp_path, repo)


def test_a_link_below_the_external_modules_folder_is_judged_as_in_a_module(tmp_path):
    repo = _checkout(tmp_path)
    secret = _write(tmp_path / "secret.tf")
    (repo / _DOWNLOADED).mkdir(parents=True)
    (repo / _DOWNLOADED / "evil.tf").symlink_to(secret)
    message = _refusal(tmp_path, repo)
    assert "a link to a file outside the git checkout at" in message
    assert "'.external_modules/github.com/o/r/latest/evil.tf'" in message


def test_an_external_modules_folder_that_is_a_link_out_of_the_target_is_refused(
    tmp_path,
):
    # The default name is no operator's choice: the repository holds the link, and
    # checkov joins the name to the directory it scans and follows it.
    repo = _checkout(tmp_path)
    app = repo / "app"
    app.mkdir()
    outside = tmp_path / "outside"
    (app / ".external_modules").symlink_to(outside, target_is_directory=True)
    message = _refusal(tmp_path, app)
    assert "'.external_modules': the external modules folder resolves to" in message
    assert os.path.realpath(outside) in message


def test_a_directory_link_below_the_external_modules_folder_is_entered(tmp_path):
    # checkov reaches a module directory below the folder by joining its path and
    # follows links on the way. The link leads inside the checkout and outside the
    # scanned directory, so only the link reaches the module's files.
    repo = _checkout(tmp_path)
    app = repo / "app"
    outside = (tmp_path / "outside").as_posix()
    _write(repo / "shared" / "o" / "r" / "main.tf", _block(outside))
    folder = app / ".external_modules"
    folder.mkdir(parents=True)
    (folder / "github.com").symlink_to(repo / "shared", target_is_directory=True)
    message = _refusal(tmp_path, app)
    assert "'.external_modules/github.com/o/r/main.tf'" in message
    assert f"'{outside}'" in message


def test_a_directory_link_that_leaves_the_checkout_is_refused(tmp_path):
    repo = _checkout(tmp_path)
    folder = repo / ".external_modules"
    folder.mkdir()
    (folder / "github.com").symlink_to(tmp_path / "outside", target_is_directory=True)
    message = _refusal(tmp_path, repo)
    assert "'.external_modules/github.com': a link to a directory outside" in message
    assert "the git checkout at" in message


def test_a_folder_that_cannot_be_listed_is_refused(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root lists any directory")
    repo = _checkout(tmp_path)
    folder = repo / ".external_modules"
    _write(folder / "github.com" / "o" / "r" / "main.tf")
    # The owner may search a directory it cannot read. checkov reaches a module
    # below it by its path, and ASH cannot list what the folder holds.
    folder.chmod(0o311)
    try:
        message = _refusal(tmp_path, repo)
    finally:
        folder.chmod(0o755)
    assert "'.external_modules'" in message
    assert "cannot be listed" in message


def test_a_folder_the_environment_names_is_read(tmp_path, monkeypatch):
    repo = _checkout(tmp_path)
    monkeypatch.setenv("EXTERNAL_MODULES_DIR", ".modules_cache")
    module = repo / ".modules_cache" / "o" / "r" / "main.tf"
    # Four levels up from the module's directory is tmp_path.
    _write(module, _block("../../../../outside"))
    message = _refusal(tmp_path, repo)
    assert "'.modules_cache/o/r/main.tf'" in message
    assert "'../../../../outside'" in message


@pytest.mark.parametrize(
    "key",
    ["external-modules-download-path", "external_modules_download_path"],
)
def test_a_folder_the_config_file_names_is_read(tmp_path, key):
    repo = _checkout(tmp_path)
    module = repo / ".modules_cache" / "o" / "r" / "main.tf"
    _write(module, _block("../../../../outside"))
    config = _operator_config(tmp_path, f"{key}: .modules_cache\n")
    message = _refusal(tmp_path, repo, config_file=config)
    assert "'.modules_cache/o/r/main.tf'" in message
    assert "'../../../../outside'" in message


def test_a_folder_outside_the_scanned_directory_is_the_operators_own_choice(
    tmp_path, monkeypatch
):
    repo = _checkout(tmp_path)
    cache = tmp_path / "cache"
    _write(cache / "o" / "r" / "main.tf", _block("../../../../outside"))
    _write(repo / "app" / "main.tf")
    monkeypatch.setenv("EXTERNAL_MODULES_DIR", cache.as_posix())
    _runs(tmp_path, repo / "app")


@pytest.mark.parametrize(
    ("key", "with_another_name"),
    [
        pytest.param("repo-root-for-plan-enrichment", True, id="a_list_of_names"),
        pytest.param("repo_root_for_plan_enrichment", False, id="underscores"),
    ],
)
def test_a_plan_enrichment_directory_is_read_whatever_the_frameworks(
    tmp_path, key, with_another_name
):
    # checkov parses each directory its repo-root-for-plan-enrichment option names
    # with its Terraform parser, which follows local module sources. ASH passes no
    # such option, but the config file it passes can set it. The plan runner is the
    # only framework here, and it loads no module, so nothing else reads the target.
    repo = _checkout(tmp_path)
    app = repo / "app"
    _write(app / "main.tf", _block("../../outside"))
    names = [app.as_posix()]
    if with_another_name:
        names.insert(0, (tmp_path / "plans").as_posix())
    config = _enrichment_config(tmp_path, *names, key=key)
    message = _refusal(tmp_path, app, config_file=config, frameworks=["terraform_plan"])
    assert "repo-root-for-plan-enrichment" in message
    assert "'main.tf'" in message
    assert "'../../outside'" in message


def test_a_plan_enrichment_directory_whose_sources_stay_inside_runs(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "modules" / "x" / "main.tf")
    _write(repo / "app" / "main.tf", _block("../modules/x"))
    config = _enrichment_config(tmp_path, (repo / "app").as_posix())
    _runs(tmp_path, repo / "app", config_file=config, frameworks=["terraform_plan"])
    # The directory is kept because its source stays inside, not because its sources
    # go unjudged: with a source that leaves, it is refused.
    _write(repo / "app" / "main.tf", _block("../../outside"))
    app = repo / "app"
    message = _refusal(tmp_path, app, config_file=config, frameworks=["terraform_plan"])
    assert "repo-root-for-plan-enrichment" in message
    assert "'../../outside'" in message


def test_a_plan_enrichment_directory_above_the_target_is_read_as_a_root(tmp_path):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf")
    # Three levels up from the module's directory is tmp_path.
    _write(repo / "modules" / "x" / "main.tf", _block("../../../outside"))
    _runs(tmp_path, repo / "app")
    config = _enrichment_config(tmp_path, repo.as_posix())
    message = _refusal(tmp_path, repo / "app", config_file=config)
    assert "'modules/x/main.tf'" in message
    assert "'../../../outside'" in message


def test_a_plan_enrichment_directory_is_read_with_no_skip_value(tmp_path):
    # A known ignore path (`venv/`) is a --skip-path value, which keeps the walk of
    # the target out of the directory. checkov's Terraform parser gets no such
    # value for a plan enrichment directory, so it reads the file.
    repo = _checkout(tmp_path)
    _write(repo / "venv" / "main.tf", _block("../../outside"))
    _runs(tmp_path, repo)
    config = _enrichment_config(tmp_path, repo.as_posix())
    message = _refusal(tmp_path, repo, config_file=config)
    assert "'venv/main.tf'" in message


def test_a_plan_enrichment_directory_outside_the_checkout_is_the_operators_own_choice(
    tmp_path,
):
    repo = _checkout(tmp_path)
    plans = tmp_path / "plans"
    _write(plans / "main.tf", _block("../../elsewhere"))
    _write(repo / "app" / "main.tf")
    config = _enrichment_config(tmp_path, plans.as_posix())
    _runs(tmp_path, repo / "app", config_file=config, frameworks=["terraform_plan"])


def test_a_plan_enrichment_link_out_of_the_checkout_is_refused(tmp_path):
    # The directory is named inside the checkout, but the repository holds it as a
    # link that leads out, and checkov parses where it leads.
    repo = _checkout(tmp_path)
    app = repo / "app"
    _write(app / "main.tf")
    outside = tmp_path / "outside"
    plans = repo / "plans"
    plans.symlink_to(outside, target_is_directory=True)
    config = _enrichment_config(tmp_path, plans.as_posix())
    message = _refusal(tmp_path, app, config_file=config, frameworks=["terraform_plan"])
    assert "repo-root-for-plan-enrichment" in message
    assert f"it resolves to '{os.path.realpath(outside)}', outside" in message
    assert "the git checkout at" in message


@pytest.mark.parametrize(
    ("working_directory", "name"),
    [
        pytest.param("repo", "app", id="the_directory_checkov_runs_in"),
        pytest.param(None, ".", id="the_source_directory_when_none_is_given"),
    ],
)
def test_a_relative_plan_enrichment_name_is_resolved_from_where_checkov_runs(
    tmp_path, monkeypatch, working_directory, name
):
    # checkov resolves the name with os.path.abspath in the directory it runs in,
    # normally the filesystem root, where `app` names nothing in the checkout.
    repo = _checkout(tmp_path)
    app = repo / "app"
    _write(app / "main.tf", _block("../../outside"))
    runs_in = None if working_directory is None else tmp_path / working_directory
    monkeypatch.setattr(CheckovScanner, "_subprocess_cwd", lambda self, _: runs_in)
    config = _enrichment_config(tmp_path, name)
    message = _refusal(tmp_path, app, config_file=config, frameworks=["terraform_plan"])
    assert "'main.tf'" in message


@pytest.mark.parametrize(
    ("text", "refused"),
    [
        pytest.param('module "m" {\n  source = "../../outside\n}\n', True, id="module"),
        pytest.param('resource "a" "b" {\n  x = "../../outside\n}\n', False, id="none"),
    ],
)
def test_an_unterminated_string_follows_the_word_module(tmp_path, text, refused):
    repo = _checkout(tmp_path)
    _write(repo / "app" / "main.tf", text)
    if refused:
        message = _refusal(tmp_path, repo / "app")
        assert "an unterminated string" in message
    else:
        _runs(tmp_path, repo / "app")


def test_a_file_that_is_not_utf8_is_read_anyway(tmp_path):
    repo = _checkout(tmp_path)
    path = repo / "app" / "main.tf"
    path.parent.mkdir(parents=True)
    path.write_bytes(_block("../../outside").encode("utf-8") + b"# \xff\n")
    assert "'../../outside'" in _refusal(tmp_path, repo / "app")


def test_a_file_that_cannot_be_opened_is_refused(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root opens any file")
    repo = _checkout(tmp_path)
    path = _write(repo / "app" / "main.tf", _block("../../outside"))
    path.chmod(0)
    try:
        message = _refusal(tmp_path, repo / "app")
    finally:
        path.chmod(0o600)
    assert "it could not be read" in message


def test_a_module_link_cycle_stops_at_the_depth_bound(tmp_path):
    repo = _checkout(tmp_path)
    module = repo / "m"
    _write(module / "main.tf", _block("./self"))
    (module / "self").symlink_to(module)
    if not os.path.isdir(module.joinpath(*["self"] * 33)):
        pytest.skip("this system follows fewer than 33 links in one path")
    assert "is longer than 32" in _refusal(tmp_path, repo)


def test_the_repositorys_own_terraform_examples_run(tmp_path):
    repo = _checkout(tmp_path)
    shutil.copytree(REPO_ROOT / "deploy" / "terraform", repo / "deploy" / "terraform")
    modules = repo / "deploy" / "terraform" / "modules"
    examples = sorted(modules.glob("*/examples/basic"))
    assert examples
    for target in (repo, *examples):
        _runs(tmp_path, target)
