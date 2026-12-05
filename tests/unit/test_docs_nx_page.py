# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The Nx page: its workspace, its census entry, its template and its place in the nav.

WHY THIS EXISTS
---------------
docs/content/how-to/ci/nx.md shows an Nx workspace as three JSON blocks: the nx.json that
defines the ash-scan target, and the project.json of two projects that opt in. The nx
leg of the Docs CI Runners workflow writes every block of the page at its save-as path
and runs the target over the workspace they make, so the blocks are the workspace, and
rewording one changes what the leg runs. The checks that read every CI page see a block
that parses and a marker that is well formed, and nothing more, so a block that drifts
from the workspace, a page that drops out of the navigation, or a template that stops
rendering to its page would pass them all.

WHAT IT READS
-------------
The real page, its .md.template twin and docs/content/.nav.yml, and scratch copies of
the page with one change each, which the readers here must report.

- The three kind=nx blocks equal the workspace below as JSON values, at the save-as
  paths below. The two project files carry runner=none with a reason the reason rules
  accept, and nx.json carries none.
- The census holds the page as one entry on the nx leg, the nx.json block, and counts
  the two project files as runner=none.
- The template renders to the page with the current release, and holds the release
  placeholder once, in the sample of what ``ash --version`` prints.
- The navigation lists the page under CI systems.
- The page and its template pass the marker, config, CLI and link checks.
- The commands and settings a CI reader copies are on the page as written, and so are
  the cautions a review found it has to state.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]

NX_PAGE = "docs/content/how-to/ci/nx.md"
NX_TEMPLATE = NX_PAGE + ".template"
NAV_FILE = "docs/content/.nav.yml"
NAV_ENTRY = "how-to/ci/nx.md"
NX_MARKER_PREFIX = "<!-- doctest: config kind=nx"
RELEASE_PLACEHOLDER = "{{RELEASE}}"
VERSION_SAMPLE = "awslabs/automated-security-helper v"

#: The workspace the page builds: nx.json, with the one target that scans a project, and
#: the project.json of the two projects that opt in.
NX_JSON = {
    "defaultBase": "main",
    "targetDefaults": {
        "ash-scan": {
            "executor": "nx:run-commands",
            "options": {
                "command": (
                    "ash scan --mode local --no-progress --source-dir . "
                    "--output-dir .ash/ash_output --fail-on-findings "
                    "--fail-on-incomplete-scanners --no-allow-stale-content-db"
                ),
                "cwd": "{projectRoot}",
            },
            "cache": True,
            "inputs": [
                "{projectRoot}/**/*",
                "!{projectRoot}/.ash/ash_output/**/*",
                {"runtime": "ash --version"},
                {"runtime": "date -u +%F"},
            ],
            "outputs": ["{projectRoot}/.ash/ash_output"],
        }
    },
}
API_PROJECT = {"name": "api", "targets": {"ash-scan": {}}}
SHARED_PROJECT = {"name": "shared", "targets": {"ash-scan": {}}}

#: (save-as path, the file's JSON value, whether the block is marked runner=none), in
#: the order the page shows them.
WORKSPACE = [
    ("nx.json", NX_JSON, False),
    ("apps/api/project.json", API_PROJECT, True),
    ("libs/shared/project.json", SHARED_PROJECT, True),
]


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _checks():
    return _load("_ash_docs_checks", REPO_ROOT / "scripts" / "docs_checks.py")


def _manager():
    module = _load(
        "_ash_nx_page_template_manager",
        REPO_ROOT / "scripts" / "version_template_manager.py",
    )
    return module.VersionTemplateManager(REPO_ROOT)


def _text(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _page(rel: str, text: str):
    """The page ``rel`` parsed from ``text``, a scratch copy that is never written."""
    return _checks().parse_page(REPO_ROOT / rel, REPO_ROOT, text=text)


def _messages(findings) -> str:
    return "; ".join(str(finding) for finding in findings)


# ---------------------------------------------------------------------------
# The three blocks are the workspace
# ---------------------------------------------------------------------------


def _workspace_problems(page) -> list[str]:
    """What differs between the nx blocks of ``page`` and the workspace the page builds:
    the paths they save, their language, their JSON values, and which of them is marked
    runner=none with a reason the reason rules accept."""
    checks = _checks()
    blocks = []
    for block in page.blocks:
        marker = checks.ci_marker(block)
        if marker is not None and marker.kind == "nx":
            blocks.append((marker, block))
    saved = [marker.save_as for marker, _ in blocks]
    expected = [path for path, _, _ in WORKSPACE]
    if saved != expected:
        return [f"the nx blocks save {saved}, not {expected}"]
    problems: list[str] = []
    for (marker, block), (path, value, unrun) in zip(blocks, WORKSPACE):
        if block.lang != "json":
            problems.append(f"{path} is a {block.lang} block, not json")
        try:
            actual = json.loads(block.body)
        except ValueError as exc:
            problems.append(f"{path} does not parse as JSON: {exc}")
            continue
        if actual != value:
            problems.append(f"{path} holds {actual!r}, not {value!r}")
        if (marker.runner == "none") != unrun:
            problems.append(
                f"{path} {'lacks' if unrun else 'carries'} runner=none, which "
                f"{'every project file' if unrun else 'the nx.json block'} "
                f"{'has' if unrun else 'does not have'}"
            )
        if unrun and checks._reason_problem(marker.reason) is not None:
            problems.append(f"{path} has a reason that the reason rules refuse")
    return problems


def _drop_the_first_runner_none(text: str) -> str:
    return re.sub(r' runner=none reason="[^"]*"', "", text, count=1)


#: One change to the page each, and every one makes the nx blocks differ from the
#: workspace. Each is applied once, to the first place it matches.
MUTATIONS = {
    "cache turned off": lambda text: text.replace('"cache": true', '"cache": false', 1),
    "a gate flag dropped": lambda text: text.replace(
        " --fail-on-incomplete-scanners", "", 1
    ),
    "the date input changed": lambda text: text.replace(
        '"date -u +%F"', '"date -u +%Y"', 1
    ),
    "a project renamed": lambda text: text.replace('"name": "api"', '"name": "web"', 1),
    "a project moved": lambda text: text.replace(
        "save-as=libs/shared/project.json", "save-as=libs/other/project.json", 1
    ),
    "runner none dropped": _drop_the_first_runner_none,
    "the last block fenced yaml": lambda text: text.replace(
        '```json\n{\n  "name": "shared"', '```yaml\n{\n  "name": "shared"', 1
    ),
}


@pytest.mark.integration
@pytest.mark.parametrize("rel", [NX_PAGE, NX_TEMPLATE])
def test_the_nx_blocks_are_the_workspace_the_page_builds(rel):
    """Three config kind=nx blocks, in this order: nx.json, which a runner runs, and the
    project.json of the api and shared projects, each marked runner=none. Their JSON
    values and save-as paths are the workspace's, on the page and on its template."""
    problems = _workspace_problems(_page(rel, _text(rel)))
    assert problems == [], "\n".join(problems)


@pytest.mark.unit
@pytest.mark.parametrize("change", sorted(MUTATIONS))
def test_a_change_to_a_block_of_the_workspace_is_reported(change):
    """The control: a scratch copy of the page with one change, to a value, a path, a
    marker or a fence, differs from the workspace, so the comparison above can fail."""
    text = _text(NX_PAGE)
    changed = MUTATIONS[change](text)
    assert changed != text, f"{change}: the change found nothing to change on the page"
    assert _workspace_problems(_page(NX_PAGE, changed)) != [], change


# ---------------------------------------------------------------------------
# The census
# ---------------------------------------------------------------------------


def _fence_lines(text: str) -> list[int]:
    """The line of the opening fence under each nx marker of the page, counted from 1
    without the docs parser: a marker sits on the line above its fence."""
    return [
        number + 1
        for number, line in enumerate(text.split("\n"), 1)
        if line.startswith(NX_MARKER_PREFIX)
    ]


@pytest.mark.integration
def test_the_page_is_one_entry_on_the_nx_leg():
    """The nx leg runs the nx.json block, the first nx block of the page, which has no
    event and extends nothing. The two project files are counted as runner=none, and
    nothing is static-only."""
    text = _text(NX_PAGE)
    fences = _fence_lines(text)
    assert len(fences) == len(WORKSPACE), f"the page marks {len(fences)} nx blocks"
    first, second, third = fences
    census = _checks().ci_runner_census([_page(NX_PAGE, text)])
    assert list(census.legs) == [("nx", NX_PAGE)], list(census.legs)
    (entry,) = census.legs[("nx", NX_PAGE)]
    assert (
        entry.page,
        entry.line,
        entry.kind,
        entry.composed_from,
        entry.event,
        entry.changed_files,
    ) == (NX_PAGE, first, "nx", None, None, False)
    assert [(e.page, e.line, e.kind) for e in census.runner_none] == [
        (NX_PAGE, second, "nx"),
        (NX_PAGE, third, "nx"),
    ]
    assert census.static_only == []


@pytest.mark.unit
def test_a_project_file_without_runner_none_would_be_a_second_entry_on_the_leg():
    """The control: with runner=none dropped from the first project file, the nx leg
    holds two entries and one block is left as runner=none, so the counts above can
    tell the markers apart."""
    text = _text(NX_PAGE)
    changed = _drop_the_first_runner_none(text)
    assert changed != text
    census = _checks().ci_runner_census([_page(NX_PAGE, changed)])
    assert [e.line for e in census.legs[("nx", NX_PAGE)]] == _fence_lines(text)[:2]
    assert [e.line for e in census.runner_none] == _fence_lines(text)[2:]


# ---------------------------------------------------------------------------
# The template
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_the_nx_template_renders_to_the_page():
    """The page is its template rendered for the current release. The template holds the
    release placeholder once, where the page shows what ``ash --version`` prints, and no
    version placeholder, since the page names no install ref."""
    manager = _manager()
    assert NX_PAGE in manager.target_files, (
        "VersionTemplateManager.target_files does not list the nx page, so `generate` "
        "never renders its template"
    )
    template, page = _text(NX_TEMPLATE), _text(NX_PAGE)
    release = manager.packaged_release()
    assert template.count(RELEASE_PLACEHOLDER) == 1
    assert f"{VERSION_SAMPLE}{RELEASE_PLACEHOLDER}\n" in template
    assert "{{VERSION}}" not in template
    assert "{{" not in page
    assert f"{VERSION_SAMPLE}{release}\n" in page
    assert manager.render(template, release) == page


@pytest.mark.unit
def test_a_template_that_differs_from_the_page_does_not_render_to_it():
    """The control: a template with one more line, or with a misspelled placeholder,
    renders to something other than the page."""
    manager = _manager()
    template, page = _text(NX_TEMPLATE), _text(NX_PAGE)
    release = manager.packaged_release()
    assert manager.render(template + "A line the page lacks.\n", release) != page
    misspelled = template.replace(RELEASE_PLACEHOLDER, "{{RELASE}}")
    assert misspelled != template
    assert manager.render(misspelled, release) != page


@pytest.mark.integration
def test_the_release_placeholder_is_not_in_an_install_command_of_the_template():
    findings = _checks().check_release_placeholders(REPO_ROOT)
    about_nx = [f for f in findings if f.path == NX_TEMPLATE]
    assert about_nx == [], _messages(about_nx)


# ---------------------------------------------------------------------------
# The navigation
# ---------------------------------------------------------------------------


def _ci_systems(document) -> list[str] | None:
    """The pages listed in the nav section named CI systems, or None when there is no
    such section."""
    if isinstance(document, dict):
        for key, value in document.items():
            if key == "CI systems" and isinstance(value, list):
                return [
                    item if isinstance(item, str) else str(next(iter(item.values())))
                    for item in value
                ]
            found = _ci_systems(value)
            if found is not None:
                return found
    elif isinstance(document, list):
        for item in document:
            found = _ci_systems(item)
            if found is not None:
                return found
    return None


@pytest.mark.integration
def test_the_nav_lists_the_nx_page_under_ci_systems():
    text = _text(NAV_FILE)
    assert NAV_ENTRY in (_ci_systems(yaml.safe_load(text)) or []), (
        f"{NAV_FILE} has no entry for {NAV_ENTRY} in its CI systems section"
    )
    findings = _checks().check_nav(REPO_ROOT)
    about_nx = [f for f in findings if NAV_ENTRY in str(f)]
    assert about_nx == [], _messages(about_nx)


@pytest.mark.unit
def test_a_nav_without_the_nx_entry_does_not_list_the_page():
    """The control: the nav with the line that names the page removed lists every other
    CI page and not this one."""
    lines = _text(NAV_FILE).split("\n")
    kept = [line for line in lines if not line.strip().endswith(NAV_ENTRY)]
    assert len(kept) == len(lines) - 1
    listed = _ci_systems(yaml.safe_load("\n".join(kept)))
    assert listed is not None and NAV_ENTRY not in listed
    assert "how-to/ci/gitlab-ci.md" in listed


# ---------------------------------------------------------------------------
# The page passes the checks every page passes
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize("rel", [NX_PAGE, NX_TEMPLATE])
def test_the_page_and_its_template_pass_the_page_checks(rel):
    """The marker, config, CLI and link checks, on the real page and on its template:
    every marker well formed, every block valid for its kind, every ash line a command
    ASH has, every link and anchor resolving."""
    checks = _checks()
    path = REPO_ROOT / rel
    for name, found in (
        ("markers", checks.check_markers([path], REPO_ROOT)),
        ("config", checks.check_config_blocks([path], REPO_ROOT)),
        ("cli", checks.check_cli([path], REPO_ROOT)),
        ("links", checks.check_links([path], REPO_ROOT)),
    ):
        assert found == [], f"{name}: {_messages(found)}"


@pytest.mark.unit
def test_a_bad_option_in_the_scan_command_of_the_page_is_reported(tmp_path):
    """The control: the page with an option ``ash scan`` does not have in its nx.json
    command gets a CLI finding naming it, so the CLI check above reads that command."""
    changed = _text(NX_PAGE).replace("--no-progress", "--no-such-option", 1)
    assert "--no-such-option" in changed
    scratch = tmp_path / "docs" / "nx.md"
    scratch.parent.mkdir(parents=True)
    scratch.write_text(changed, encoding="utf-8")
    found = [str(f) for f in _checks().check_cli([scratch], tmp_path)]
    assert any("--no-such-option is not an option of 'ash scan'" in m for m in found), (
        found
    )


@pytest.mark.integration
def test_the_page_has_the_one_block_the_docs_runner_runs():
    """The page is covered by the docs examples through its ``ash --version`` block, the
    only block that is run, and the sample after it is the version check's output."""
    page = _page(NX_PAGE, _text(NX_PAGE))
    run = [b for b in page.blocks if b.family == "shell" and b.mode == "run"]
    assert [b.body.strip() for b in run] == ["ash --version"]
    samples = [
        b
        for b in page.blocks
        if b.marker is not None and b.marker.mode == "output" and b.lang == "text"
    ]
    assert [b.body.strip() for b in samples] == [
        f"{VERSION_SAMPLE}{_manager().packaged_release()}"
    ]


# ---------------------------------------------------------------------------
# What a CI reader copies
# ---------------------------------------------------------------------------

#: The commands and settings the page tells a reader to write, each as the page writes
#: it: the two Nx commands, run through npx once the workspace's packages are installed,
#: what GitLab CI and GitHub Actions need to clone the base, the variables Nx reads for
#: the two commits, and the link to the exit codes.
CI_LITERALS = (
    "npx nx affected -t ash-scan --output-style=static",
    "npx nx run-many -t ash-scan --output-style=static",
    'GIT_DEPTH: "0"',
    "fetch-depth: 0",
    "NX_BASE",
    "NX_HEAD",
    "CI_MERGE_REQUEST_DIFF_BASE_SHA",
    "CI_COMMIT_SHA",
    "../../reference/exit-codes.md",
)
NX_COMMANDS = CI_LITERALS[:2]


def _missing_from(text: str) -> list[str]:
    """The literals of CI_LITERALS that ``text`` lacks, and each Nx command that is not
    a block of its own."""
    missing = [literal for literal in CI_LITERALS if literal not in text]
    shown = {
        block.body.strip()
        for block in _page(NX_PAGE, text).blocks
        if block.lang == "text"
    }
    return missing + [f"{c} as a text block" for c in NX_COMMANDS if c not in shown]


@pytest.mark.integration
def test_the_page_gives_the_ci_commands_and_settings_as_written():
    missing = _missing_from(_text(NX_PAGE))
    assert missing == [], f"the nx page lacks: {missing}"


@pytest.mark.unit
@pytest.mark.parametrize("literal", CI_LITERALS)
def test_a_page_without_a_ci_command_or_setting_is_reported(literal):
    """The control: the page with one of them reworded lacks it."""
    text = _text(NX_PAGE)
    changed = text.replace(literal, literal.replace("-", "~").replace("_", "~"))
    assert changed != text, f"{literal} is not on the page"
    assert _missing_from(changed) != []


# ---------------------------------------------------------------------------
# What a review found the page has to say
# ---------------------------------------------------------------------------

#: One caution each, as the page writes it on one line. ASH reads no .nxignore, so a file
#: that only .nxignore lists is scanned although Nx leaves it out of the hash. A workspace
#: that nx migrate moved to Nx 24 keeps project-based affected until the setting or
#: NX_LEGACY_AFFECTED says otherwise. A nested project's files are outside
#: {projectRoot}/**/* although ASH scans them. A gate that reads a cache trusts whatever
#: wrote to it. The packages are installed before npx runs Nx.
CAUTION_LITERALS = (
    "reads `.gitignore` and `.ignore` files, not `.nxignore`",
    "`affected.legacy`",
    "`NX_LEGACY_AFFECTED`",
    "`{projectRoot}/**/*` leaves both out",
    "--output-style=static --skip-nx-cache`",
    "such as runs on protected branches",
    "`npm ci`",
)


def _cautions_missing_from(text: str) -> list[str]:
    """The cautions of CAUTION_LITERALS that ``text`` lacks."""
    return [literal for literal in CAUTION_LITERALS if literal not in text]


@pytest.mark.integration
def test_the_page_states_the_cautions_a_review_found():
    missing = _cautions_missing_from(_text(NX_PAGE))
    assert missing == [], f"the nx page lacks: {missing}"


@pytest.mark.unit
@pytest.mark.parametrize("literal", CAUTION_LITERALS)
def test_a_page_without_a_caution_is_reported(literal):
    """The control: the page with one of them taken out lacks it."""
    text = _text(NX_PAGE)
    changed = text.replace(literal, "~")
    assert changed != text, f"{literal} is not on the page"
    assert literal in _cautions_missing_from(changed)
