# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A template says which of its text is true for which release.

Why this file exists
--------------------
scripts/version_template_manager.py renders each of its target pages from a template,
for the release the page pins (3.8.0 when this was written), and the templates are
written for the release in development. A render respells the commands in the code of a
page and never rewrites its prose, because a sentence that names a spelling says what it
says on every page. So the page on running ASH with pre-commit, pinned to 3.8.0, told its
reader about ``--only-scanners``, ``--add-scanners``, the ``precommit.only_scanners`` and
``precommit.add_scanners`` keys, the operator's ``default_scanners``, ``--staged``,
express mode and a shorter precommit report set, none of which 3.8.0 has: at the v3.8.0
tag, ``git grep`` over automated_security_helper finds none of those options or keys,
and finds ``exclude_scanners`` in three files. No wording of those sentences is true on
both pages, and rewording them would delete what the release in development documents.

So a template marks the text that is true for some releases only, with a release
section:

    <!-- release: since 3.9.0 -->
    text for 3.9.0 and every later release
    <!-- release: end -->
    <!-- release: before 3.9.0 -->
    text for every release before 3.9.0
    <!-- release: end -->

A render keeps the text of a section the release it renders for is in, leaves out the
text of every other section, and leaves out every marker line, so no page carries one.
Each marker is an HTML comment alone on its line, which mkdocs keeps out of a page if it
ever renders one. A version that names no release (a branch, a placeholder) reads the
newest text, as it reads the newest spellings. A marker that is none of the three forms
or shares its line with other text, a section opened inside another, an end with no
section open and a section never closed are refused, naming the line, so a slip cannot
leave both texts on a page, or drop one from every page. A marker inside a fenced block
is code: a page can show one.

What is asserted
----------------
The sections row by row through ``render``; the page ``generate`` writes, and its refusal
of a template it cannot read; and the pre-commit page itself: at each place where 3.8.0
and the release in development differ, its page for 3.8.0 says what 3.8.0 does and not
what the newer release does, its page for 3.9.0 the reverse, and both keep the anchors
other pages link to. The list of the scanner spellings 3.9 adds, which the check of every
page reads (tests/unit/test_version_template_release_spellings.py), is held to the
options and config keys this tree has.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from tests.utils.release_spellings import SELECTION_SPELLINGS_ADDED

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "version_template_manager.py"
PRE_COMMIT_TEMPLATE = (
    REPO_ROOT / "docs" / "content" / "how-to" / "pre-commit.md.template"
)
REPO = "automated-security-" + "helper"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "version_template_manager_release_sections", SCRIPT_PATH
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MODULE = _load_module()
MANAGER = MODULE.VersionTemplateManager(REPO_ROOT)

SINCE = "<!-- release: since 3.9.0 -->"
BEFORE = "<!-- release: before 3.9.0 -->"
END = "<!-- release: end -->"

#: A paragraph for 3.9.0 and later, and its counterpart for the releases before 3.9.0,
#: between two paragraphs that every release reads.
TWO_TEXTS = (
    "Every release.\n"
    "\n"
    f"{SINCE}\n"
    "The newer text.\n"
    "\n"
    f"{END}\n"
    f"{BEFORE}\n"
    "The older text.\n"
    "\n"
    f"{END}\n"
    "Every release again.\n"
)
NEWER = "Every release.\n\nThe newer text.\n\nEvery release again.\n"
OLDER = "Every release.\n\nThe older text.\n\nEvery release again.\n"


@pytest.mark.parametrize("version", ["3.9.0", "3.9.1", "3.10.0", "4.0.0"])
def test_a_render_from_the_release_of_a_section_on_keeps_its_text(version):
    """Text for a release is kept on the page of that release and of every later one,
    the text for the releases before it is left out, and no marker reaches the page."""
    assert MANAGER.render(TWO_TEXTS, version) == NEWER


@pytest.mark.parametrize("version", ["3.8.0", "3.8.99", "2.0.0"])
def test_a_render_for_an_earlier_release_keeps_the_text_for_it(version):
    """Text for a later release is left out of the page of an earlier one, the text for
    the releases before the section's release is kept, and no marker reaches the page."""
    assert MANAGER.render(TWO_TEXTS, version) == OLDER


@pytest.mark.parametrize("version", ["main", "{{VERSION}}", "feature/release-sections"])
def test_a_version_that_names_no_release_reads_the_newest_text(version):
    """As it reads the newest spellings: spellings_for_release leaves a command as the
    template writes it for a version that does not start with a release number."""
    assert MANAGER.render(TWO_TEXTS, version) == NEWER


def test_the_text_of_a_section_is_rendered_like_the_rest_of_the_page():
    """The sections are resolved first, and the render goes on as before: a kept
    section's placeholders become the version, and its commands take the spellings of
    the release, as the text around it does."""
    template = (
        f"{BEFORE}\n"
        "```bash\n"
        "pipx install git+https://example.invalid/a.git@v{{VERSION}}\n"
        "ash scan fs . --add-scanners grype\n"
        "```\n"
        f"{END}\n"
        f"{SINCE}\n"
        "Run `ash scan fs .` on ASH {{RELEASE}}.\n"
        f"{END}\n"
    )
    assert MANAGER.render(template, "3.8.0") == (
        "```bash\n"
        "pipx install git+https://example.invalid/a.git@v3.8.0\n"
        "ash scan --source-dir . --scanners grype\n"
        "```\n"
    )
    assert MANAGER.render(template, "3.9.0") == "Run `ash scan fs .` on ASH 3.9.0.\n"


def test_a_marker_in_a_fenced_block_is_code_and_stays_on_every_page():
    """A page can show the syntax: a marker line inside a fenced block belongs to the
    block on every render, while the section around the block is still resolved."""
    block = f"```markdown\n{SINCE}\nnewer text\n{END}\n```\n"
    template = f"{SINCE}\nThe newer text.\n{END}\n{block}"
    assert MANAGER.render(template, "3.8.0") == block
    assert MANAGER.render(template, "3.9.0") == "The newer text.\n" + block


#: (template, the line the refusal names). Each is refused whatever the release.
MALFORMED = [
    pytest.param(
        f"a\n<!-- release: after 3.9.0 -->\nb\n{END}\n", 2, id="an-unknown-word"
    ),
    pytest.param(
        f"a\n<!-- release: since 3.9 -->\nb\n{END}\n", 2, id="not-a-release-number"
    ),
    pytest.param(f"a\n<!-- release: since -->\nb\n{END}\n", 2, id="no-release"),
    pytest.param(f"a\n<!-- release since 3.9.0 -->\nb\n{END}\n", 2, id="no-colon"),
    pytest.param(
        f"a\n<!-- release: since 3.9.0\nb\n{END}\n", 2, id="not-closed-on-its-line"
    ),
    pytest.param(
        f"a\nText <!-- release: since 3.9.0 -->\nb\n{END}\n", 2, id="text-before-it"
    ),
    pytest.param(f"a\n{SINCE} text\nb\n{END}\n", 2, id="text-after-it"),
    pytest.param(f"a\n{END}\n", 2, id="an-end-with-nothing-open"),
    pytest.param(f"{SINCE}\na\n{BEFORE}\nb\n{END}\n", 3, id="a-section-inside-another"),
    pytest.param(f"a\n{SINCE}\nb\n", 2, id="never-closed"),
    pytest.param(
        f"a\n{SINCE}\n```\nb\n{END}\n", 2, id="closed-only-inside-a-fenced-block"
    ),
]


@pytest.mark.parametrize("version", ["3.8.0", "3.9.0"])
@pytest.mark.parametrize(("template", "line"), MALFORMED)
def test_a_malformed_marker_is_refused_naming_its_line(template, line, version):
    """A refusal names the line to fix: the marker that cannot be read, the second
    opening, the end with nothing open, or the opening of a section never closed (an end
    marker inside a fenced block is code, and closes nothing)."""
    with pytest.raises(MODULE.ReleaseSectionError, match=rf"\bline {line}\b"):
        MANAGER.render(template, version)


def test_the_refusal_is_a_value_error():
    """generate reports a template it cannot render as a failed file, because it
    catches the error, and a docs build that renders one stops with it."""
    assert issubclass(MODULE.ReleaseSectionError, ValueError)


def _project(root: Path, template: str) -> Path:
    """A project whose one page, page.md, pins 3.8.0, with ``template`` beside it."""
    root.mkdir()
    root.joinpath("pyproject.toml").write_text(
        "[project]\n"
        f'name = "{REPO}"\n'
        'version = "3.8.0"\n'
        "\n"
        "[tool.commitizen]\n"
        'version = "3.8.0"\n',
        encoding="utf-8",
    )
    root.joinpath("page.md.template").write_text(template, encoding="utf-8")
    root.joinpath("page.md").write_text("The page as it was.\n", encoding="utf-8")
    return root


def test_generate_writes_the_text_of_the_release_it_renders_for(tmp_path):
    root = _project(tmp_path / "project", TWO_TEXTS)
    manager = MODULE.VersionTemplateManager(root)
    assert manager.generate_file(root / "page.md.template") is MODULE.FileResult.DONE
    assert root.joinpath("page.md").read_text(encoding="utf-8") == OLDER


def test_generate_refuses_a_template_whose_sections_cannot_be_read(tmp_path, capsys):
    """The page is left as it was, and what generate prints names the template and the
    line of the section that is never closed."""
    root = _project(tmp_path / "project", f"Every release.\n{SINCE}\nThe newer text.\n")
    manager = MODULE.VersionTemplateManager(root)
    assert manager.generate_file(root / "page.md.template") is MODULE.FileResult.FAILED
    assert root.joinpath("page.md").read_text(encoding="utf-8") == (
        "The page as it was.\n"
    )
    printed = capsys.readouterr().out
    assert "page.md.template" in printed, printed
    assert "line 2" in printed, printed


def _words(text: str) -> str:
    """``text`` with each run of whitespace read as one blank, as a paragraph reads."""
    return " ".join(text.split())


def _pre_commit_page(version: str) -> str:
    """The pre-commit page as a render for ``version`` writes it, as _words reads it."""
    template = PRE_COMMIT_TEMPLATE.read_text(encoding="utf-8")
    return _words(MANAGER.render(template, version))


#: (what the page says for 3.8.0, what it says for 3.9.0 and later) at each place where
#: the two releases differ. None where 3.8.0 has nothing in its place: the newer text is
#: left out. The older text is the page as v3.8.0 shipped it wherever its words still
#: hold. v3.8.0 has no ``--staged`` or ``--express`` option and no shorter precommit
#: report set, and its precommit mode runs the five scanners and any that ``--scanners``
#: adds (interactions/run_ash_scan.py there: the five are joined to the names given).
PRE_COMMIT_SPANS = [
    pytest.param(
        "- runs five scanners: bandit, detect-secrets, checkov, cdk-nag, and npm-audit. "
        "`--scanners` can add others but cannot remove these; `--exclude-scanners` "
        "removes them. See [Choosing the scanners](#scanner-selection).",
        "- runs five scanners by default: bandit, detect-secrets, checkov, cdk-nag, and "
        "npm-audit. `--add-scanners` adds others to that set; `--only-scanners` "
        "replaces the set and runs exactly what it names; `--exclude-scanners` removes "
        "names, whichever source added them. The deprecated `--scanners` behaves like "
        "`--add-scanners` here. See [Choosing the scanners](#scanner-selection).",
        id="the-scanners-the-hook-runs",
    ),
    pytest.param(
        "- scans the whole repository on every run, not only the staged files. A commit "
        "that touches one file is still blocked by a finding in a file committed "
        "earlier.",
        "- with `--staged` (which the hook passes), scans the staged files instead of "
        "the whole repository, so a one-file commit pays for one file. See "
        "[Staged-file scope](#staged-scope).",
        id="what-the-hook-scans",
    ),
    pytest.param(
        "- prints simplified output and writes the usual reports to `.ash/ash_output/`.",
        "- prints simplified output and writes reports to `.ash/ash_output/`. Precommit "
        "mode writes only the reports the hook actually consumes: the text summary and "
        "the SARIF report the exit code is computed from, instead of the full report "
        "set every other mode writes.",
        id="the-reports-it-writes",
    ),
    pytest.param(
        None,
        "## Staged-file scope (`--staged`) {#staged-scope}",
        id="the-staged-file-scope-section",
    ),
    pytest.param(
        "Precommit mode runs the five scanners above and any that `--scanners` adds. "
        "Nothing replaces that set: `--exclude-scanners` removes names from it, and it "
        "applies last, so an excluded name does not run, whichever of the two included "
        "it.",
        "The selection precommit mode runs is resolved in this order, later entries "
        "winning: 1. The mode default: the five scanners above. 2. The operator's "
        "`default_scanners`, in a trusted config: `only` replaces the default set and "
        "`add` adds to it ([Choose which scanners run by default]"
        "(configure.md#default-scanners)). Every mode reads it, not only precommit.",
        id="choosing-the-scanners",
    ),
    pytest.param(
        None,
        "project_name: my-project precommit: only_scanners: - bandit - detect-secrets",
        id="the-precommit-config-example",
    ),
    pytest.param(
        None,
        "A committer can still widen one run with `--add-scanners`, or override the "
        "file entirely with `--only-scanners`. `--scanners` keeps working with a "
        "deprecation warning; it is the same additive selection `--add-scanners` now "
        "names explicitly.",
        id="widening-one-run",
    ),
    pytest.param(
        "Measured on a repository of three files, later runs take 11 to 15 seconds. "
        "checkov is the slowest scanner. Scan time grows with the size of the "
        "repository, because every run scans all of it.",
        "Every later run's cost scales with the size of the repository unless "
        "`--staged` narrows the scan: without the flag, each commit scans the whole "
        "tree, however small the change.",
        id="what-a-later-run-costs",
    ),
    pytest.param(
        None,
        "| The same, with `--only-scanners bandit,detect-secrets` | ~7.0 s | ~4.7 s |",
        id="the-cost-of-a-narrowed-selection",
    ),
    pytest.param(
        None,
        "[Express mode](express-mode.md) removes it: add `--express` to the hook's "
        "`args`, and the first commit starts a resident warm daemon paired with the "
        "hook's own environment",
        id="express-mode",
    ),
    pytest.param(
        "| Cost | 11 to 15 seconds after the first run ([What it costs](#cost)) | "
        "Installs the scanner tools each build, or uses an image you prepared |",
        "| Cost | A few seconds per commit after the first run, growing with the staged "
        "set ([What it costs](#cost)) | Installs the scanner tools each build, or uses "
        "an image you prepared |",
        id="the-cost-beside-a-ci-scan",
    ),
    pytest.param(
        "| Scanners | The five in [What the hook runs](#behavior), plus any you add "
        "with `--scanners` | Every scanner your configuration enables, including the "
        "ones precommit mode leaves out, such as semgrep, opengrep, grype, trivy, and "
        "gitleaks |",
        "| Scanners | The five in [What the hook runs](#behavior), plus any you add "
        "with `--add-scanners` or `precommit.add_scanners`; `--only-scanners` or "
        "`precommit.only_scanners` replaces them with the ones it names ([Choosing "
        "the scanners](#scanner-selection)) | Every scanner your configuration "
        "enables, including the ones precommit mode leaves out, such as semgrep, "
        "opengrep, grype, trivy, and gitleaks |",
        id="the-scanners-beside-a-ci-scan",
    ),
]


@pytest.mark.parametrize(("older", "newer"), PRE_COMMIT_SPANS)
def test_the_pre_commit_page_says_what_each_release_does(older, newer):
    """The page for 3.8.0 says what 3.8.0 does and not what the newer release does; the
    page for 3.9.0 says what the template has always said, and not what 3.8.0 did."""
    for_3_8 = _pre_commit_page("3.8.0")
    for_3_9 = _pre_commit_page("3.9.0")
    assert _words(newer) not in for_3_8, f"the page for 3.8.0 says: {newer}"
    assert _words(newer) in for_3_9, f"the page for 3.9.0 no longer says: {newer}"
    if older is not None:
        assert _words(older) in for_3_8, f"the page for 3.8.0 should say: {older}"
        assert _words(older) not in for_3_9, f"the page for 3.9.0 says: {older}"


@pytest.mark.parametrize(
    "newer_only",
    [
        "--staged",
        "--express",
        "Express mode",
        "deprecated `--scanners`",
        "deprecation warning",
    ],
)
def test_the_pre_commit_page_for_3_8_names_nothing_3_8_lacks(newer_only):
    """3.8.0 has neither ``--staged`` nor ``--express``, and ``--scanners`` is its own
    flag there, not a deprecated one."""
    assert newer_only not in _pre_commit_page("3.8.0"), newer_only


#: The anchors of the pre-commit page that other pages link to (the how-to, persona and
#: integration pages, configure.md), and the ones it links to itself.
LINKED_ANCHORS = (
    "add",
    "behavior",
    "scanner-selection",
    "stages",
    "cost",
    "with-ci",
    "full-scan",
)


@pytest.mark.parametrize("version", ["3.8.0", "3.9.0"])
def test_the_pre_commit_page_keeps_its_linked_anchors_and_no_marker(version):
    """A guard: the headings other pages link to stay out of the release sections, so
    each render has them, and no render carries a marker."""
    page = MANAGER.render(PRE_COMMIT_TEMPLATE.read_text(encoding="utf-8"), version)
    assert "<!-- release" not in page
    for anchor in LINKED_ANCHORS:
        assert "{#" + anchor + "}" in page, anchor


def test_every_selection_spelling_3_9_adds_is_an_option_or_key_of_this_tree():
    """A control of the list the check of every page reads: each option is one of
    ``ash scan`` and its subjects, hidden or not, and each config key a field of the
    config model, under ``precommit`` where the spelling says so. A renamed option or
    key fails here, instead of leaving the check reading a spelling nobody writes."""
    import typer.main

    from automated_security_helper.cli.main import app
    from automated_security_helper.config.ash_config import (
        AshConfig,
        PrecommitModeConfig,
    )
    from tests.utils.helpers import declared_params

    scan = typer.main.get_command(app).commands["scan"]
    options = {
        option
        for param in declared_params("scan", scan)
        for option in (*param.opts, *getattr(param, "secondary_opts", ()))
    }
    keys = {
        *AshConfig.model_fields,
        *PrecommitModeConfig.model_fields,
        *(f"precommit.{name}" for name in PrecommitModeConfig.model_fields),
    }
    for spelling in SELECTION_SPELLINGS_ADDED:
        known = options if spelling.startswith("--") else keys
        assert spelling in known, spelling
