# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``convert`` keeps an existing template unless told to overwrite it.

Why this file exists
--------------------
``convert_to_template`` wrote ``<doc>.template`` from the rendered doc whenever the
doc held a version reference, with no check that a template already existed. A
template is hand-maintained once it exists: it carries placeholders the rendered
doc holds only as plain numbers (``{{RELEASE}}`` in a table, which no pattern
recognizes on the way back), so a second ``convert`` replaced the template with
one missing those placeholders, and the next ``generate`` wrote the stale values
over the doc. The existing template is now kept, and ``--overwrite`` is the
explicit way to replace it.

``--overwrite`` replaces a template only with one that renders back to the doc it was
written from. A doc that pins two releases, that names ``{{VERSION}}`` in its text, or
that holds a spelling its release does not read (a command of a newer ASH on a page
pinned to an older one) comes back different when the template is rendered for the
release the doc pins, so the next ``generate`` would write something other than the doc
it was converted from. That refusal is a failure of the run, and the template stays as
it was.

``--overwrite`` never replaces a template that holds a release marker. A render leaves
out the text of every release section the page's release is not in, and every marker
line, so a page holds the text of one release only, and the template written from it
renders back to the page without the text of the other releases. The render-back check
alone let ``convert --overwrite`` delete every since-3.9.0 section of the pre-commit
page's template. The refusal names the template and the line of its first marker, and
it too fails the run. A marker inside a fenced block is code: the page keeps it, and it
refuses nothing.

``--overwrite`` never replaces a template whose render for the release the page pins
writes older spellings of its commands either. A page for a release before 3.9 holds
that release's spellings (``ash scan --source-dir .`` for ``ash scan fs .``), so the
template written from it renders back to the page and has lost the newer spellings its
predecessor holds, which the render-back check cannot see. A template that already
renders to the page is kept, with a note; one that does not is refused, and the refusal
fails the run.

``--overwrite`` never replaces a template that holds a placeholder the template written
from the doc would lack. The doc holds ``{{RELEASE}}`` as a plain number, and
``{{VERSION}}`` as one wherever no install pin names it (a version in a sentence), and
only a pin is written back as a placeholder, so the template written from the doc
renders back to it and has lost them, which the render-back check cannot see. Each
placeholder is counted: a template that holds two where the written one holds one is
refused too. The refusal names the placeholder and the first line of the template that
holds one the written template lacks, and it fails the run.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "version_template_manager.py"
REPO = "automated-security-" + "helper"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "version_template_manager_convert_keeps", SCRIPT_PATH
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


module = _load_module()
VersionTemplateManager = module.VersionTemplateManager

DOC = f"pip install git+https://github.com/awslabs/{REPO}.git@v3.4.0\n\n| release | 3.4.0 |\n"
HAND_EDITED_TEMPLATE = (
    f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n\n"
    "| release | {{RELEASE}} |\n"
)
RELEASE_PLACEHOLDER = "{{RELEASE}}"
VERSION_PLACEHOLDER = "{{VERSION}}"
#: A template whose one placeholder is the install pin, which convert writes again from
#: the doc: a replacement loses the paragraph the doc lacks and nothing else.
PIN_ONLY_TEMPLATE = (
    f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n\n"
    "A paragraph the page lacks.\n"
)


@pytest.fixture
def doc_and_template(tmp_path):
    doc = tmp_path / "README.md"
    doc.write_text(DOC, encoding="utf-8")
    template = tmp_path / "README.md.template"
    template.write_text(HAND_EDITED_TEMPLATE, encoding="utf-8")
    return doc, template


@pytest.fixture
def doc_and_pin_only_template(tmp_path):
    doc = tmp_path / "README.md"
    doc.write_text(DOC, encoding="utf-8")
    template = tmp_path / "README.md.template"
    template.write_text(PIN_ONLY_TEMPLATE, encoding="utf-8")
    return doc, template


def test_an_existing_template_is_kept(doc_and_template, tmp_path, capsys):
    doc, template = doc_and_template
    assert VersionTemplateManager(tmp_path).convert_to_template(doc) is False
    assert template.read_text(encoding="utf-8") == HAND_EDITED_TEMPLATE
    assert "keeping it" in capsys.readouterr().out


def test_overwrite_refuses_a_template_whose_placeholder_the_page_holds_as_a_number(
    doc_and_template, tmp_path, capsys
):
    """The doc holds the release as a plain number where the template holds
    ``{{RELEASE}}``, and no pattern turns it back into one: the template written from
    the doc renders back to it and has lost the placeholder, so the next generate would
    write the number where it stood."""
    doc, template = doc_and_template

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.FAILED
    assert template.read_text(encoding="utf-8") == HAND_EDITED_TEMPLATE
    out = capsys.readouterr().out
    assert f"not replacing {template}: line 3 of it holds {RELEASE_PLACEHOLDER}" in out
    assert f"would hold 0 of the 1 {RELEASE_PLACEHOLDER}" in out
    assert "Created template" not in out


def test_overwrite_replaces_a_template_whose_placeholders_the_page_gives_back(
    doc_and_pin_only_template, tmp_path
):
    """The control for the refusal: the template's one placeholder is the install pin,
    which convert writes again, so the replacement keeps it and drops what the doc
    lacks."""
    doc, template = doc_and_pin_only_template

    assert VersionTemplateManager(tmp_path).convert_to_template(doc, overwrite=True)

    text = template.read_text(encoding="utf-8")
    assert "@v{{VERSION}}" in text
    assert "| release | 3.4.0 |" in text
    assert "A paragraph the page lacks." not in text


def test_overwrite_counts_each_placeholder_and_names_the_line_that_cannot_come_back(
    tmp_path, capsys
):
    """``{{VERSION}}`` is written again where a pin pattern reads the doc, and only
    there, so a template that holds it in a sentence as well holds more of them than the
    template written from the doc. The line named is the sentence's, not the pin's."""
    pin = f"pip install git+https://github.com/awslabs/{REPO}.git@v"
    doc = tmp_path / "README.md"
    doc.write_text(_page("3.4.0", "\nASH v3.4.0 is current.\n"), encoding="utf-8")
    kept = f"{pin}{VERSION_PLACEHOLDER}\n\nASH v{VERSION_PLACEHOLDER} is current.\n"
    template = tmp_path / "README.md.template"
    template.write_text(kept, encoding="utf-8")

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.FAILED
    assert template.read_text(encoding="utf-8") == kept
    out = capsys.readouterr().out
    assert f"not replacing {template}: line 3 of it holds {VERSION_PLACEHOLDER}" in out
    assert f"would hold 1 of the 2 {VERSION_PLACEHOLDER}" in out
    assert "Created template" not in out


def test_overwrite_names_the_earlier_line_when_both_placeholders_are_lost(
    tmp_path, capsys
):
    """The template loses ``{{VERSION}}`` on line 3 and ``{{RELEASE}}`` on line 5: the
    refusal names the line that comes first, whichever placeholder it holds."""
    pin = f"pip install git+https://github.com/awslabs/{REPO}.git@v"
    doc = tmp_path / "README.md"
    doc.write_text(
        _page("3.4.0", "\nASH v3.4.0 is current.\n\n| release | 3.4.0 |\n"),
        encoding="utf-8",
    )
    kept = (
        f"{pin}{VERSION_PLACEHOLDER}\n"
        "\n"
        f"ASH v{VERSION_PLACEHOLDER} is current.\n"
        "\n"
        f"| release | {RELEASE_PLACEHOLDER} |\n"
    )
    template = tmp_path / "README.md.template"
    template.write_text(kept, encoding="utf-8")

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.FAILED
    assert template.read_text(encoding="utf-8") == kept
    out = capsys.readouterr().out
    assert f"not replacing {template}: line 3 of it holds {VERSION_PLACEHOLDER}" in out


def test_convert_and_the_target_list_follow_one_template_rule(tmp_path, monkeypatch):
    """Where a template sits is written once; convert and generate both ask it."""
    # Red before: there was no one place. convert_file built the template's name
    # itself, so changing the rule in template_path_for left convert writing the old
    # name; the monkeypatch of the shared rule fails there with no such attribute.
    manager = VersionTemplateManager(tmp_path)
    monkeypatch.setattr(
        manager, "template_beside", lambda page: page.with_name(page.name + ".kept")
    )
    page = tmp_path / "docs" / "guide.md"
    page.parent.mkdir()
    page.write_text(DOC, encoding="utf-8")

    assert manager.convert_to_template(page) is True

    kept = tmp_path / "docs" / "guide.md.kept"
    assert manager.template_path_for("docs/guide.md") == kept
    assert kept.is_file()
    assert not (tmp_path / "docs" / "guide.md.template").exists()


def test_a_doc_with_no_template_is_converted(tmp_path):
    """The control: the first convert still writes the template."""
    doc = tmp_path / "README.md"
    doc.write_text(DOC, encoding="utf-8")
    assert VersionTemplateManager(tmp_path).convert_to_template(doc) is True
    assert "{{VERSION}}" in (tmp_path / "README.md.template").read_text(
        encoding="utf-8"
    )


def test_convert_all_passes_overwrite_through(doc_and_pin_only_template, tmp_path):
    # The template here loses nothing on the way back, so the effect of the flag is a
    # replacement, which the run counts.
    doc, template = doc_and_pin_only_template
    manager = VersionTemplateManager(tmp_path)
    manager.target_files = ["README.md"]
    assert manager.convert_all_to_templates() == 0
    assert template.read_text(encoding="utf-8") == PIN_ONLY_TEMPLATE
    assert manager.convert_all_to_templates(overwrite=True) == 1
    assert "A paragraph the page lacks." not in template.read_text(encoding="utf-8")


def test_a_refused_overwrite_of_a_template_with_a_placeholder_fails_the_convert_run(
    doc_and_template, tmp_path
):
    doc, template = doc_and_template
    manager = VersionTemplateManager(tmp_path)
    manager.target_files = ["README.md"]

    assert manager.convert_all_to_templates(overwrite=True) == 0

    assert manager.failures == [doc]
    assert template.read_text(encoding="utf-8") == HAND_EDITED_TEMPLATE


def test_the_cli_has_an_overwrite_flag(
    doc_and_pin_only_template, tmp_path, monkeypatch
):
    # The template loses nothing on the way back, so the effect of the flag is a
    # replacement.
    doc, template = doc_and_pin_only_template
    monkeypatch.setattr(
        sys,
        "argv",
        ["version_template_manager.py", "convert", "--project-root", str(tmp_path)],
    )
    original_init = VersionTemplateManager.__init__

    def init(self, project_root):
        original_init(self, project_root)
        self.target_files = ["README.md"]

    monkeypatch.setattr(VersionTemplateManager, "__init__", init)
    module.main()
    assert template.read_text(encoding="utf-8") == PIN_ONLY_TEMPLATE
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "version_template_manager.py",
            "convert",
            "--overwrite",
            "--project-root",
            str(tmp_path),
        ],
    )
    module.main()
    assert "A paragraph the page lacks." not in template.read_text(encoding="utf-8")


def _page(release: str, rest: str = "") -> str:
    """A doc with one install command pinned to ``release``, then ``rest``."""
    return f"pip install git+https://github.com/awslabs/{REPO}.git@v{release}\n{rest}"


#: Docs whose template, written by convert and rendered for the release they pin, is not
#: the doc: the placeholder named in text comes back as a number, two pins come back as
#: one, and a command of a newer ASH comes back in the spelling of the pinned release.
NOT_GIVEN_BACK = {
    "a placeholder in its text": _page(
        "3.4.0", "\nThe template writes `{{VERSION}}` for the release.\n"
    ),
    "two pinned releases": _page("3.3.0") + _page("3.4.0"),
    "a newer spelling on an older release": _page(
        "3.8.0", "\n```bash\nash scan fs .\n```\n"
    ),
}


@pytest.mark.parametrize("page_text", NOT_GIVEN_BACK.values(), ids=list(NOT_GIVEN_BACK))
def test_overwrite_refuses_a_template_that_does_not_render_back_to_the_page(
    page_text, tmp_path, capsys
):
    # Red before: convert_file wrote the template over the hand-maintained one and said
    # it had, so the next generate wrote a page that was not the one converted from.
    doc = tmp_path / "README.md"
    doc.write_text(page_text, encoding="utf-8")
    template = tmp_path / "README.md.template"
    template.write_text(HAND_EDITED_TEMPLATE, encoding="utf-8")
    manager = VersionTemplateManager(tmp_path)

    assert manager.convert_file(doc, overwrite=True) is module.FileResult.FAILED

    assert template.read_text(encoding="utf-8") == HAND_EDITED_TEMPLATE
    out = capsys.readouterr().out
    assert f"not replacing {template}" in out
    assert "would not give it back" in out
    assert "Created template" not in out


def test_the_refusal_names_the_line_the_template_would_change(tmp_path, capsys):
    doc = tmp_path / "README.md"
    doc.write_text(NOT_GIVEN_BACK["a newer spelling on an older release"], "utf-8")
    template = tmp_path / "README.md.template"
    template.write_text(HAND_EDITED_TEMPLATE, encoding="utf-8")

    converted = VersionTemplateManager(tmp_path).convert_to_template(
        doc, overwrite=True
    )

    assert converted is False
    assert (
        "Rendered for 3.8.0, line 4 of the page is 'ash scan fs .' and the template "
        "writes 'ash scan --source-dir .'." in capsys.readouterr().out
    )


def test_two_pinned_releases_are_named_by_the_refusal(tmp_path, capsys):
    doc = tmp_path / "README.md"
    doc.write_text(NOT_GIVEN_BACK["two pinned releases"], encoding="utf-8")
    (tmp_path / "README.md.template").write_text(HAND_EDITED_TEMPLATE, "utf-8")

    VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert "The page pins 2 releases (3.3.0, 3.4.0)" in capsys.readouterr().out


def test_a_page_that_holds_its_own_releases_spellings_replaces_the_template(tmp_path):
    """The control for the refusal: a page pinned to a release before the subjects, in
    that release's own spellings, renders back from its template, so overwrite goes on."""
    doc = tmp_path / "README.md"
    doc.write_text(
        _page("3.8.0", "\n```bash\nash scan --source-dir .\n```\n"), encoding="utf-8"
    )
    template = tmp_path / "README.md.template"
    template.write_text(PIN_ONLY_TEMPLATE, encoding="utf-8")

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.DONE
    assert "ash scan --source-dir ." in template.read_text(encoding="utf-8")
    assert "@v{{VERSION}}" in template.read_text(encoding="utf-8")


def test_a_template_that_does_not_exist_is_written_whatever_the_page_pins(tmp_path):
    """The check guards a template that would be lost. With none to replace, convert
    writes what it always did, so a doc that pins two releases still gets its first
    template."""
    doc = tmp_path / "README.md"
    doc.write_text(NOT_GIVEN_BACK["two pinned releases"], encoding="utf-8")

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.DONE
    written = (tmp_path / "README.md.template").read_text(encoding="utf-8")
    assert written.count("{{VERSION}}") == 2


def test_a_refused_overwrite_fails_the_convert_run(tmp_path, monkeypatch, capsys):
    doc = tmp_path / "README.md"
    doc.write_text(NOT_GIVEN_BACK["two pinned releases"], encoding="utf-8")
    template = tmp_path / "README.md.template"
    template.write_text(HAND_EDITED_TEMPLATE, encoding="utf-8")
    manager = VersionTemplateManager(tmp_path)
    manager.target_files = ["README.md"]

    assert manager.convert_all_to_templates(overwrite=True) == 0
    assert manager.failures == [doc]

    original_init = VersionTemplateManager.__init__

    def init(self, project_root):
        original_init(self, project_root)
        self.target_files = ["README.md"]

    monkeypatch.setattr(VersionTemplateManager, "__init__", init)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "version_template_manager.py",
            "convert",
            "--overwrite",
            "--project-root",
            str(tmp_path),
        ],
    )
    assert module.main() == 1
    assert template.read_text(encoding="utf-8") == HAND_EDITED_TEMPLATE
    assert "were not converted to templates" in capsys.readouterr().err


SINCE = "<!-- release: since 3.9.0 -->"
BEFORE = "<!-- release: before 3.9.0 -->"
END = "<!-- release: end -->"

#: A template with a release section on each side of 3.9.0. Its first marker is line 3.
SECTIONED_TEMPLATE = (
    f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n"
    "\n"
    f"{SINCE}\n"
    "Text for 3.9.0 and every later release.\n"
    f"{END}\n"
    f"{BEFORE}\n"
    "Text for every release before 3.9.0.\n"
    f"{END}\n"
)
PRE_COMMIT_PAGE = REPO_ROOT / "docs" / "content" / "how-to" / "pre-commit.md"
PRE_COMMIT_TEMPLATE = PRE_COMMIT_PAGE.with_name("pre-commit.md.template")


def _marker_refusal(template: Path, line: int, marker: str) -> str:
    """How the refusal to replace ``template`` starts when its line ``line`` is the
    release marker ``marker``."""
    return (
        f"Error: not replacing {template}: line {line} of it is a release marker "
        f"({marker})."
    )


def _sectioned_page_and_template(root: Path, release: str) -> tuple[Path, Path]:
    """README.md as the render of SECTIONED_TEMPLATE for ``release``, and that template
    beside it."""
    page = VersionTemplateManager(root).render(SECTIONED_TEMPLATE, release)
    doc = root / "README.md"
    doc.write_text(page, encoding="utf-8")
    template = root / "README.md.template"
    template.write_text(SECTIONED_TEMPLATE, encoding="utf-8")
    return doc, template


@pytest.mark.parametrize("release", ["3.8.0", "3.9.0"])
def test_overwrite_refuses_a_template_that_holds_a_release_section(
    release, tmp_path, capsys
):
    # Red before: the page holds the text of the one release it was rendered for, so
    # the template written from it rendered back to the page and convert replaced the
    # template: the other release's section and every marker were gone.
    doc, template = _sectioned_page_and_template(tmp_path, release)

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.FAILED
    assert template.read_text(encoding="utf-8") == SECTIONED_TEMPLATE
    out = capsys.readouterr().out
    assert _marker_refusal(template, 3, SINCE) in out
    assert "would lose the text of every other release" in out
    assert "Created template" not in out


def test_overwrite_refuses_a_template_with_a_marker_a_render_refuses(tmp_path, capsys):
    """A marker that is none of the three forms is read as a marker, as a render reads
    it: the template cannot be rendered at all, and replacing it would drop the section
    its author opened."""
    doc = tmp_path / "README.md"
    doc.write_text(DOC, encoding="utf-8")
    unreadable = "<!-- release: after 3.9.0 -->"
    kept = f"{HAND_EDITED_TEMPLATE}{unreadable}\nText for later releases.\n{END}\n"
    template = tmp_path / "README.md.template"
    template.write_text(kept, encoding="utf-8")

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.FAILED
    assert template.read_text(encoding="utf-8") == kept
    assert _marker_refusal(template, 4, unreadable) in capsys.readouterr().out


def test_a_refused_overwrite_of_a_sectioned_template_fails_the_convert_run(
    tmp_path, monkeypatch, capsys
):
    _doc, template = _sectioned_page_and_template(tmp_path, "3.8.0")
    original_init = VersionTemplateManager.__init__

    def init(self, project_root):
        original_init(self, project_root)
        self.target_files = ["README.md"]

    monkeypatch.setattr(VersionTemplateManager, "__init__", init)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "version_template_manager.py",
            "convert",
            "--overwrite",
            "--project-root",
            str(tmp_path),
        ],
    )

    assert module.main() == 1
    assert template.read_text(encoding="utf-8") == SECTIONED_TEMPLATE
    captured = capsys.readouterr()
    assert _marker_refusal(template, 3, SINCE) in captured.out
    assert "were not converted to templates" in captured.err


def test_overwrite_keeps_the_pre_commit_template_and_its_release_sections(
    tmp_path, capsys
):
    """The page this was found on. pre-commit.md pins one release and its template
    holds the text of each side of 3.9.0, so a template converted from the page would
    keep the text of one side only."""
    source = PRE_COMMIT_TEMPLATE.read_text(encoding="utf-8")
    first_marker = next(
        (number, line)
        for number, line in enumerate(source.split("\n"), start=1)
        if line.startswith("<!-- release:")
    )
    doc = tmp_path / "pre-commit.md"
    doc.write_text(PRE_COMMIT_PAGE.read_text(encoding="utf-8"), encoding="utf-8")
    template = tmp_path / "pre-commit.md.template"
    template.write_text(source, encoding="utf-8")

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    # Red before: the overwrite went through (DONE), since the page renders back.
    assert result is module.FileResult.FAILED
    assert template.read_text(encoding="utf-8") == source
    assert _marker_refusal(template, *first_marker) in capsys.readouterr().out


def test_overwrite_replaces_a_template_whose_markers_sit_in_a_fenced_block(tmp_path):
    """The control for the refusal: a marker inside a fenced block is code. A render
    keeps it, so the page holds it and the template written from the page does too."""
    fenced = (
        f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n"
        "\n"
        "```markdown\n"
        f"{SINCE}\n"
        "text for 3.9.0 and every later release\n"
        f"{END}\n"
        "```\n"
    )
    manager = VersionTemplateManager(tmp_path)
    doc = tmp_path / "README.md"
    doc.write_text(manager.render(fenced, "3.8.0"), encoding="utf-8")
    template = tmp_path / "README.md.template"
    template.write_text(fenced, encoding="utf-8")

    assert manager.convert_file(doc, overwrite=True) is module.FileResult.DONE
    assert template.read_text(encoding="utf-8") == fenced


def test_overwrite_replaces_a_template_without_a_marker_from_the_same_page(tmp_path):
    """The control for the refusal: the same page, beside a template that holds no
    release marker, is converted as it was before."""
    doc, template = _sectioned_page_and_template(tmp_path, "3.8.0")
    template.write_text(PIN_ONLY_TEMPLATE, encoding="utf-8")

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.DONE
    assert template.read_text(encoding="utf-8") == (
        f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n"
        "\n"
        "Text for every release before 3.9.0.\n"
    )


#: A template that writes its command the way 3.9 spells it. A render for 3.8.0 writes
#: the spelling 3.8 reads, so the page that pins 3.8.0 holds ``ash scan --source-dir .``.
NEWER_SPELLINGS_TEMPLATE = (
    f"pip install git+https://github.com/awslabs/{REPO}.git@v{{{{VERSION}}}}\n"
    "\n"
    "```bash\n"
    "ash scan fs .\n"
    "```\n"
)


def _page_and_template_in_newer_spellings(
    root: Path, release: str, template_text: str
) -> tuple[Path, Path]:
    """README.md as the render of NEWER_SPELLINGS_TEMPLATE for ``release``, with
    ``template_text`` beside it as its template."""
    doc = root / "README.md"
    doc.write_text(
        VersionTemplateManager(root).render(NEWER_SPELLINGS_TEMPLATE, release),
        encoding="utf-8",
    )
    template = root / "README.md.template"
    template.write_text(template_text, encoding="utf-8")
    return doc, template


def test_overwrite_keeps_a_template_that_already_renders_to_the_page_in_older_spellings(
    tmp_path, capsys
):
    # Red before: the page holds `ash scan --source-dir .`, the template written from it
    # renders back to the page, and convert replaced the template that holds
    # `ash scan fs .` with one that holds the spelling 3.8 reads.
    doc, template = _page_and_template_in_newer_spellings(
        tmp_path, "3.8.0", NEWER_SPELLINGS_TEMPLATE
    )

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.SKIPPED
    assert template.read_text(encoding="utf-8") == NEWER_SPELLINGS_TEMPLATE
    out = capsys.readouterr().out
    assert f"Template {template} already renders to {doc}" in out
    assert "Created template" not in out


def test_overwrite_refuses_a_template_that_writes_older_spellings_and_differs(
    tmp_path, capsys
):
    # Red before: the same replacement, over a template that had also been edited since
    # the page was rendered.
    edited = f"{NEWER_SPELLINGS_TEMPLATE}A paragraph the page lacks.\n"
    doc, template = _page_and_template_in_newer_spellings(tmp_path, "3.8.0", edited)

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.FAILED
    assert template.read_text(encoding="utf-8") == edited
    out = capsys.readouterr().out
    assert f"not replacing {template}" in out
    assert "lose the newer ones" in out
    assert "Created template" not in out


def test_overwrite_replaces_a_template_when_the_release_reads_every_spelling(tmp_path):
    """The control for both: a page that pins 3.9.0 holds the spellings the template
    holds, so the template written from it loses none and overwrite goes on."""
    edited = f"{NEWER_SPELLINGS_TEMPLATE}A paragraph the page lacks.\n"
    doc, template = _page_and_template_in_newer_spellings(tmp_path, "3.9.0", edited)

    result = VersionTemplateManager(tmp_path).convert_file(doc, overwrite=True)

    assert result is module.FileResult.DONE
    assert template.read_text(encoding="utf-8") == NEWER_SPELLINGS_TEMPLATE
