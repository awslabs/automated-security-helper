# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What docs/content/contributing/releases.md says about the release sections of a
template, held to the sentence that says it and to scripts/version_template_manager.py.

Why this file exists
--------------------
A template marks text that is true for some releases only with a release section, and a
render keeps the sections of the release it renders for and leaves out the others and
every marker line. The page that tells a maintainer how a version-pinned page is
rendered said that a render for 3.9 or a later release "changes nothing but the
placeholders", and it named neither the sections, nor their three markers, nor the
refusals of a template whose sections cannot be read. Nor did it say that ``convert``
keeps a template that holds a marker, which a page converted back into a template would
lose the text of every other release from.

Each test quotes the page with ``assert_on_page`` and then probes the template manager:
the page's own example of a section is rendered for releases on each side of its
markers, each refusal the page names is raised by a template written to have it, and
``generate`` and ``convert --overwrite`` are run over a project of one page. The list of
commands the page says a template writes names each ``ash results`` verb a render
respells.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

from tests.unit.docs.test_page_claims import CONTENT, assert_on_page
from tests.utils.release_spellings import RESULTS_VERBS_MOVED

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "version_template_manager.py"
RELEASES = "contributing/releases.md"
REPO = "automated-security-" + "helper"

SINCE = "<!-- release: since 3.9.0 -->"
BEFORE = "<!-- release: before 3.9.0 -->"
END = "<!-- release: end -->"

#: A fenced block of Markdown on the page: its opening fence, its body, and the fence
#: that closes it.
_MARKDOWN_BLOCK = re.compile(
    r"^```markdown\n(?P<body>.*?)^```$", re.MULTILINE | re.DOTALL
)


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "version_template_manager_releases_page", SCRIPT_PATH
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MODULE = _load_module()
MANAGER = MODULE.VersionTemplateManager(REPO_ROOT)


def _the_pages_example() -> str:
    """The body of the block on the page that shows a release section."""
    page = (CONTENT / RELEASES).read_text(encoding="utf-8")
    for block in _MARKDOWN_BLOCK.finditer(page):
        if SINCE in block["body"]:
            return block["body"]
    pytest.fail(f"docs/content/{RELEASES} shows no release section in a markdown block")


def _project_of_one_page(root: Path, template: str) -> tuple[Path, Path]:
    """A project at ``root`` whose one page, page.md, pins 3.8.0, with ``template``
    beside it: (the page, the template)."""
    root.mkdir()
    root.joinpath("pyproject.toml").write_text(
        f'[project]\nname = "{REPO}"\nversion = "3.8.0"\n\n'
        '[tool.commitizen]\nversion = "3.8.0"\n',
        encoding="utf-8",
    )
    page = root / "page.md"
    page.write_text("The page as it was.\n", encoding="utf-8")
    beside = root / "page.md.template"
    beside.write_text(template, encoding="utf-8")
    return page, beside


def _run(monkeypatch, root: Path, *arguments: str) -> int:
    """scripts/version_template_manager.py run with ``arguments`` over ``root``, with
    page.md as its one target."""
    original_init = MODULE.VersionTemplateManager.__init__

    def init(self, project_root):
        original_init(self, project_root)
        self.target_files = ["page.md"]

    monkeypatch.setattr(MODULE.VersionTemplateManager, "__init__", init)
    monkeypatch.setattr(
        sys,
        "argv",
        ["version_template_manager.py", *arguments, "--project-root", str(root)],
    )
    return MODULE.main()


def test_the_page_says_a_render_leaves_out_the_sections_its_release_is_not_in():
    """The sentence it replaces said a render for 3.9 changes nothing but the
    placeholders, which stopped being true when a template could hold a section."""
    assert_on_page(
        RELEASES,
        "A render for 3.9 or a later release leaves the commands as the template "
        "writes them. A render for any release also leaves out the text of each "
        "release section that release is not in, and every marker line.",
    )
    page = " ".join((CONTENT / RELEASES).read_text(encoding="utf-8").split())
    assert "changes nothing but the placeholders" not in page
    template = f"```bash\nash scan fs .\n```\n{BEFORE}\nOlder text.\n{END}\n"
    assert MANAGER.render(template, "3.9.0") == "```bash\nash scan fs .\n```\n"


def test_the_page_names_the_three_markers_and_its_example_renders_as_it_says():
    assert_on_page(
        RELEASES,
        "`<!-- release: since X.Y.Z -->` opens a section kept on the page of "
        "release X.Y.Z and of every later release, `<!-- release: before X.Y.Z -->` "
        "opens one kept on the page of every earlier release, and "
        "`<!-- release: end -->` closes the section that is open.",
    )
    assert_on_page(
        RELEASES,
        "A render leaves out the text of every section the release it renders for is "
        "not in, and every marker line, so no page carries one.",
    )
    assert_on_page(
        RELEASES,
        "A version that does not start with a release number, such as a branch name, "
        "reads the `since` sections and not the `before` ones.",
    )
    example = _the_pages_example()
    newer = "text for 3.9.0 and every later release\n"
    older = "text for every release before 3.9.0\n"
    for version in ("3.9.0", "3.10.0", "4.0.0", "main"):
        assert MANAGER.render(example, version) == newer, version
    for version in ("3.8.0", "3.8.99", "2.0.0"):
        assert MANAGER.render(example, version) == older, version


def test_the_page_says_a_marker_inside_a_fenced_block_is_code():
    assert_on_page(
        RELEASES,
        "A marker inside a fenced block is code: it is kept on every page, and it "
        "neither opens nor closes a section.",
    )
    block = f"```markdown\n{SINCE}\nnewer text\n{END}\n```\n"
    for version in ("3.8.0", "3.9.0"):
        assert MANAGER.render(block, version) == block, version
    # The end marker inside the block does not close the section around it.
    around = f"{BEFORE}\n{block}{END}\n"
    assert MANAGER.render(around, "3.8.0") == block
    assert MANAGER.render(around, "3.9.0") == ""


#: (what the page says a render refuses, a template that has it, the line the refusal
#: names)
REFUSALS = [
    pytest.param(
        "a line that starts an HTML comment with the word `release` but is not one of "
        "the three markers alone on its line",
        f"Text.\n<!-- release: after 3.9.0 -->\nMore text.\n{END}\n",
        2,
        id="a-marker-it-cannot-read",
    ),
    pytest.param(
        "a section opened inside another",
        f"{SINCE}\nNewer text.\n{BEFORE}\nOlder text.\n{END}\n",
        3,
        id="a-section-inside-another",
    ),
    pytest.param(
        "an end marker with no section open",
        f"Text.\n{END}\n",
        2,
        id="an-end-with-nothing-open",
    ),
    pytest.param(
        "a section that is never closed",
        f"Text.\n{SINCE}\nNewer text.\n",
        2,
        id="a-section-never-closed",
    ),
]


@pytest.mark.parametrize(("says", "template", "line"), REFUSALS)
def test_the_page_names_each_template_a_render_refuses(says, template, line):
    assert_on_page(
        RELEASES,
        "`render` refuses a template whose sections it cannot read, naming the line "
        "to fix:",
    )
    assert_on_page(RELEASES, says)
    for version in ("3.8.0", "3.9.0"):
        with pytest.raises(MODULE.ReleaseSectionError, match=rf"^line {line}:"):
            MANAGER.render(template, version)


def test_the_page_says_generate_fails_a_template_a_render_refuses(
    tmp_path, monkeypatch, capsys
):
    assert_on_page(
        RELEASES,
        "`generate` then names the template as one it could not render, leaves its "
        "page as it was, and exits with status 1.",
    )
    root = tmp_path / "project"
    page, template = _project_of_one_page(root, f"Text.\n{SINCE}\nNewer text.\n")

    assert _run(monkeypatch, root, "generate") == 1

    assert page.read_text(encoding="utf-8") == "The page as it was.\n"
    assert str(template) in capsys.readouterr().err


def test_the_page_says_convert_keeps_a_template_that_holds_a_release_marker(
    tmp_path, monkeypatch, capsys
):
    assert_on_page(
        RELEASES,
        "For each file in `target_files` that has no template and pins ASH, it writes "
        "one from the rendered page, and turns every version reference it finds into "
        "the placeholder, including deliberately older ones.",
    )
    assert_on_page(
        RELEASES,
        "It keeps a template that exists unless it is run as `convert --overwrite`, "
        "and even then it replaces one only when the template it writes renders back "
        "to the page, and never one that holds a release marker: a page holds the "
        "text of one release only, so the template written from it would lose the "
        "others.",
    )
    assert_on_page(
        RELEASES,
        "It names the template and the line of its first marker, and the run fails.",
    )
    sectioned = (
        f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n"
        "\n"
        f"{SINCE}\n"
        "Newer text.\n"
        f"{END}\n"
    )
    root = tmp_path / "project"
    page, template = _project_of_one_page(root, sectioned)
    page.write_text(MANAGER.render(sectioned, "3.8.0"), encoding="utf-8")
    manager = MODULE.VersionTemplateManager(root)
    fresh = tmp_path / "fresh.md"
    fresh.write_text(MANAGER.render(sectioned, "3.8.0"), encoding="utf-8")

    assert manager.convert_file(fresh) is MODULE.FileResult.DONE
    written = tmp_path / "fresh.md.template"
    assert "@v{{VERSION}}" in written.read_text(encoding="utf-8")
    assert manager.convert_file(page) is MODULE.FileResult.SKIPPED
    assert _run(monkeypatch, root, "convert", "--overwrite") == 1

    assert template.read_text(encoding="utf-8") == sectioned
    refusal = f"not replacing {template}: line 3 of it is a release marker ({SINCE})."
    assert refusal in capsys.readouterr().out


def test_the_page_says_convert_keeps_a_template_whose_render_writes_older_spellings(
    tmp_path, monkeypatch, capsys
):
    assert_on_page(
        RELEASES,
        "It does not replace a template either when rendering it for the release the "
        "page pins writes older spellings of its commands: a page for a release before "
        "3.9 holds the older spellings, so the template written from it would lose the "
        "newer ones. It leaves such a template as it is when the template already "
        "renders to the page, and when it does not, it names the template and the run "
        "fails.",
    )
    text = (
        f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n"
        "\n"
        "```bash\n"
        "ash scan fs .\n"
        "```\n"
    )
    root = tmp_path / "project"
    page, template = _project_of_one_page(root, text)
    page.write_text(MANAGER.render(text, "3.8.0"), encoding="utf-8")
    manager = MODULE.VersionTemplateManager(root)

    assert manager.convert_file(page, overwrite=True) is MODULE.FileResult.SKIPPED
    assert template.read_text(encoding="utf-8") == text

    stale = f"{text}A line the page lacks.\n"
    template.write_text(stale, encoding="utf-8")

    assert _run(monkeypatch, root, "convert", "--overwrite") == 1
    assert template.read_text(encoding="utf-8") == stale
    assert f"not replacing {template}" in capsys.readouterr().out


def test_the_page_says_convert_keeps_a_template_whose_placeholder_the_page_holds_as_a_number(
    tmp_path, monkeypatch, capsys
):
    assert_on_page(
        RELEASES,
        "Nor does it replace a template that holds a `{{RELEASE}}` or a `{{VERSION}}` "
        "that the template it writes would lack. A page holds the release as a plain "
        "number, and the version too wherever no install pin names it, so the template "
        "written from the page would hold the number where the placeholder stood. It "
        "names the placeholder and the template line that holds it, and the run fails.",
    )
    # The pin's {{VERSION}} is written back by convert, so each refusal names line 3,
    # the one that holds a placeholder the page holds as a plain number.
    pin = f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n"
    probes = (
        ("release", f"{pin}\n| release | {{{{RELEASE}}}} |\n", "{{RELEASE}}"),
        ("version", f"{pin}\nASH v{{{{VERSION}}}} is current.\n", "{{VERSION}}"),
    )
    for name, text, placeholder in probes:
        root = tmp_path / name
        page, template = _project_of_one_page(root, text)
        page.write_text(MANAGER.render(text, "3.8.0"), encoding="utf-8")

        assert _run(monkeypatch, root, "convert", "--overwrite") == 1, name

        assert template.read_text(encoding="utf-8") == text, name
        refusal = f"not replacing {template}: line 3 of it holds {placeholder}"
        assert refusal in capsys.readouterr().out, name


def test_the_page_names_every_results_command_a_render_respells():
    """A template writes each ``ash results`` command the page lists, and a render for
    3.8 respells it to the top-level command that release has."""
    page = " ".join((CONTENT / RELEASES).read_text(encoding="utf-8").split())
    for verb in RESULTS_VERBS_MOVED:
        assert f"`ash results {verb}`" in page, verb
        respelled = MODULE.spellings_for_release(f"ash results {verb}", "3.8.0")
        assert respelled == f"ash {verb}", verb
