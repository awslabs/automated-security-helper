# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The docs checks and the docs-example runner see the whole corpus, not part of it.

WHY THIS EXISTS
---------------
The corpus had guards against being empty and none against being smaller.
``collect_md_files`` raises when it finds no file, and test_docs_examples.py requires
one runnable page. Each of these regressions passed both, and every other test:

* fences indented under a list item or an admonition parsed as prose;
* ``load_pages`` keeping every other page;
* the runner skipping how-to/.

So this file counts the corpus a second time, without the docs parser, and requires
the two counts to agree: the files the gate collects, one page per file, the fences
on each page, and the pages and blocks the runner runs. The second count is written
here on purpose rather than imported. A shared helper would lose blocks on both sides
at once, and the test would agree with it.

The floors at the bottom are the other half. They pin what the runner executes today,
so a change that stops running examples, deliberately or not, has to lower a number
here in the same commit and say why. The executed-block floor is read from the
illustrative seed (docs/illustrative-seed/): it is what the runner executed at main,
plus one for every seed line a converting commit has deleted, so nothing is edited
here when a marked block starts to run, and a block deleted instead of converted
shows up as a floor the runner no longer meets. The count must also equal the floor,
not only reach it: a block added that runs raises EXECUTED_BLOCKS_ADDED_SINCE_MAIN, so
that no slack from an earlier addition hides a block deleted since.

WHAT THIS DOES NOT CHECK
------------------------
That a block is checked correctly, only that it reaches the checks. The fence and
marker rules below are the parser's rules restated, so a change to what counts as a
fence or a marker has to change both, which is the point. The languages the runner
executes and the marker keys it reads are taken from scripts/docs_checks.py, which
defines them, so the comparison cannot see one of those registries shrink. The floors
can.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

#: The runnable pages and the blocks the runner executes on them, measured at main
#: (c15148192f4) when the illustrative seed was first written. Raise the page count when
#: a page gains its first runnable block; lowering one is a decision to run fewer
#: examples, made in the commit that does it.
# Was 43: two pages had only network or repository-only blocks, now marked illustrative.
RUNNABLE_PAGES_FLOOR = 41
EXECUTED_BLOCKS_AT_MAIN = 151
#: How many lines of the illustrative seed (docs/illustrative-seed/) sat on a page the
#: runner runs at main, counted the way the seed counts now: 527 of its 640 lines. It was
#: 518 of 628 when the seed was first written (c15148192f4). Main has moved since
#: (f6cc3c03ac86), and its pages carry 12 more markers, 9 of them on pages the runner runs.
#: The seed is written once, from main, so it lists them. The seed also has a line for
#: each .md.template copy of a page, 94 of them, which no runner runs: the rendered page
#: does. And it has 19 ``runner=none`` lines on pages that are run, which are no docs
#: block either (CI_RUNNER_LINE below).
SEED_LINES_ON_RUN_PAGES_AT_MAIN = 527
#: Seed lines that left the seed by deleting their block (or turning it into something
#: nothing runs) rather than by making it run. Each such commit raises this by the
#: number of lines it removed and says in its message why the examples are not run. A
#: block that ran with no marker has no line, so deleting one moves the counter below.
SEED_LINES_RETIRED_NOT_RUN = 0
#: Blocks the runner executes beyond what main had and the seed accounts for: a block
#: added that runs. Each commit that adds one raises this by the number it adds, and each
#: commit that deletes a block that ran with no marker, which has no seed line to say so,
#: lowers it by the number it deletes. So the count of executed blocks equals its floor,
#: and no slack from an earlier addition lets a block deleted instead of converted go
#: unseen. It was 50 when the count was made exact: the runner then executed 201 blocks,
#: against the 151 it ran at main. Main's own pages have changed since (f6cc3c03ac86):
#: the runner executes 196, five fewer, because main marked or dropped more blocks than
#: it added, so the counter is 45. The Nx page's ``ash --version`` block runs, which
#: makes it 46.
EXECUTED_BLOCKS_ADDED_SINCE_MAIN = 46
SEED_DIR = REPO_ROOT / "docs" / "illustrative-seed"
#: How a seed line of a pipeline kept from its CI runner (``runner=none``) begins, which
#: the line is told apart by: restated here rather than imported, like the rest.
CI_RUNNER_LINE = "runner=none: "
#: The output samples the runner compares with their run block's output, measured the
#: same way. A sample marker the runner stops honoring would otherwise pass silently,
#: since an uncompared sample fails nothing. The floor in force is this or the count of
#: markers after a runnable block, whichever is higher, so each new marker raises it.
COMPARED_SAMPLES_FLOOR = 14

#: Directories collect_md_files leaves out, restated rather than imported, so that a
#: directory added to its list (or a page set the gate drops) shows up here.
EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "site",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "test-results",
        "__pycache__",
        ".cache",
        "__snapshots__",
    }
)
#: Paths below the repository root collect_md_files leaves out, restated the same way.
EXCLUDED_PATHS = (
    "automated_security_helper/plugin_modules/ash_ferret_plugins/spec/",
    "automated_security_helper/assets/genai-steering-guide.md",
)

_MARKER = re.compile(r"^\s*<!--\s*doctest:(.*?)-->\s*$")


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# The runner's own test module: its pytest_generate_tests decides which pages run, and
# it holds the gate and docs_checks modules the runner uses.
examples = _load(
    "_ash_docs_examples",
    REPO_ROOT / "tests" / "integration" / "docs" / "test_docs_examples.py",
)
gate = examples.gate
checks = examples.checks
runner = examples.runner

# What a session handles, read from the registries that define it rather than copied:
# the languages the runner executes, the marker key that saves a block, and the one
# bare word a marker may hold.
RUNNABLE_LANGS = checks.RUNNER_SHELLS | checks.PYTHON_LANGS
SAVE_AS = checks.SAVE_AS
BARE_KEYS = checks.BARE_KEYS
OUTPUT_MODE = checks.OUTPUT_MODE
#: The languages an output sample may not be: the ones a marker on them means
#: something else for.
NOT_SAMPLE_LANGS = (
    checks.SHELL_LANGS
    | checks.CONFIG_LANGS
    | checks.PYTHON_LANGS
    | checks.DOCKERFILE_LANGS
)


# ---------------------------------------------------------------------------
# The second count
# ---------------------------------------------------------------------------


def _walk_md_files(root: Path) -> set[str]:
    """Every .md and .md.template file git lists under root (tracked, or untracked and
    not ignored), outside the excluded directories and paths.

    A listing, not a filesystem walk, as the gate's is: a walk of the checkout
    descends into tests/pytest-temp and the scan output, which other test workers
    create and remove while this one reads, and would count the markdown they write.
    The listing is still written here rather than imported from the gate, so the two
    counts stay independent.
    """
    listing = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "*.md",
            "*.md.template",
        ],
        capture_output=True,
        check=True,
    )
    found = set()
    for entry in listing.stdout.split(b"\0"):
        if not entry:
            continue
        rel = Path(os.fsdecode(entry)).as_posix()
        if (
            (root / rel).is_file()
            and not EXCLUDED_DIRS.intersection(Path(rel).parts[:-1])
            and not rel.startswith(EXCLUDED_PATHS)
        ):
            found.add(rel)
    return found


def _marker_above(lines: list[str], index: int) -> tuple[str, dict[str, str]] | None:
    """(mode, keys) of a well-formed doctest marker on the line above lines[index].

    A marker the parser rejects (bad quoting, a stray word, a repeated key, a blank
    line before the fence, an options marker) leaves the block unmarked, so it does
    here too.
    """
    if index == 0:
        return None
    match = _MARKER.match(lines[index - 1])
    if not match:
        return None
    try:
        words = shlex.split(match.group(1))
    except ValueError:
        return None
    if not words:
        return None
    mode, rest = ("", words) if "=" in words[0] else (words[0], words[1:])
    keys: dict[str, str] = {}
    for word in rest:
        key, sep, value = word.partition("=")
        if not sep:
            if key not in BARE_KEYS:
                return None
            keys[key] = ""
            continue
        if key in keys:
            return None
        keys[key] = value
    if mode == "options":
        return None
    return mode, keys


def _blocks(text: str) -> list[dict]:
    """Each fenced block of a page: its fence line, language, marker and whether it closes.

    A fence is three or more backticks or tildes after any indentation, so fences
    inside list items and admonitions count. A backtick fence whose info string holds a
    backtick is inline code. A fence closes at the first later line made only of at
    least as many of the same character.
    """
    lines = text.split("\n")
    blocks: list[dict] = []
    current = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if current is not None:
            char, length = current["fence"]
            if stripped and set(stripped) == {char} and len(stripped) >= length:
                current["closed"] = True
                current = None
            continue
        opening = line.lstrip(" \t")
        for char in "`~":
            length = len(opening) - len(opening.lstrip(char))
            if length < 3:
                continue
            info = opening[length:]
            if char == "`" and "`" in info:
                break
            words = info.split()
            lang = words[0].strip("{}").lstrip(".").lower() if words else ""
            current = {
                "line": index + 1,
                "lang": lang,
                "marker": _marker_above(lines, index),
                "fence": (char, length),
                "closed": False,
            }
            blocks.append(current)
            break
    return blocks


def _runs(block: dict) -> bool:
    """The runner executes a closed shell or python block that is unmarked or ``run``."""
    marker = block["marker"]
    return (
        block["closed"]
        and block["lang"] in RUNNABLE_LANGS
        and (marker is None or marker[0] == "run")
    )


def _saves(block: dict) -> bool:
    """The runner writes a closed save-as block into the page's project."""
    marker = block["marker"]
    return (
        block["closed"]
        and marker is not None
        and bool(marker[1].get(SAVE_AS))
        and marker[0] != "illustrative"
    )


def _is_sample(block: dict) -> bool:
    """A closed block marked output, in a language a sample may be."""
    marker = block["marker"]
    return (
        block["closed"]
        and marker is not None
        and marker[0] == OUTPUT_MODE
        and block["lang"] not in NOT_SAMPLE_LANGS
    )


def _compared(blocks: list[dict]) -> list[int]:
    """Fence lines of the output samples the runner compares: each directly after a
    block it runs."""
    return [
        block["line"]
        for previous, block in zip(blocks, blocks[1:])
        if _is_sample(block) and _runs(previous)
    ]


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The two counts agree
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def corpus() -> list[Path]:
    return gate.collect_md_files()


@pytest.fixture(scope="module")
def pages(corpus):
    return checks.load_pages(corpus, gate.REPO_ROOT)


@pytest.mark.integration
def test_the_gate_collects_every_markdown_file(corpus):
    collected = {path.relative_to(gate.REPO_ROOT).as_posix() for path in corpus}
    walked = _walk_md_files(REPO_ROOT)
    assert len(walked) > 100, f"the walk found {len(walked)} files; nothing to compare"
    assert collected == walked, (
        f"files the gate does not check: {sorted(walked - collected)}\n"
        f"files it checks that are not docs: {sorted(collected - walked)}"
    )


@pytest.mark.integration
def test_every_collected_file_is_parsed_into_one_page(corpus, pages):
    assert len(pages) == len(corpus)
    assert [page.path for page in pages] == list(corpus)


@pytest.mark.integration
def test_every_fence_on_every_page_is_a_block(pages):
    """Per page, the parser's blocks are the fences counted here, at the same lines."""
    differ = {}
    total = 0
    for page in pages:
        expected = [block["line"] for block in _blocks(_read(page.rel))]
        total += len(expected)
        got = [block.fence_line for block in page.blocks]
        if got != expected:
            differ[page.rel] = {
                "fences the parser missed": sorted(set(expected) - set(got)),
                "blocks with no fence": sorted(set(got) - set(expected)),
                "parsed": len(got),
                "counted": len(expected),
            }
    assert total > 500, f"{total} fences in the whole corpus; nothing to compare"
    assert not differ, differ


class _Config:
    @staticmethod
    def getoption(name, default=None):
        return default


class _Metafunc:
    """What pytest hands test_docs_examples.pytest_generate_tests, for its two fixtures."""

    fixturenames = ["page", "session"]
    config = _Config()

    def __init__(self):
        self.parametrized = None

    def parametrize(self, argnames, values, ids=None):
        assert tuple(argnames) == ("page", "session"), argnames
        self.parametrized = (list(values), list(ids or []))


@pytest.fixture(scope="module")
def runner_cases():
    """The (page, session) cases the examples test makes of the base lane, from its hook.

    ASH_DOCS_LANE is cleared for the call: a count of the corpus must not depend on the
    lane that the shell running it happens to name.
    """
    metafunc = _Metafunc()
    with pytest.MonkeyPatch.context() as patched:
        patched.delenv("ASH_DOCS_LANE", raising=False)
        examples.pytest_generate_tests(metafunc)
    assert metafunc.parametrized is not None, "the hook parametrized nothing"
    cases, ids = metafunc.parametrized
    assert ids == [f"{page.rel}#session-{number}" for page, number in cases]
    assert len(set(ids)) == len(ids), "two cases share an id"
    return cases


@pytest.fixture(scope="module")
def runner_pages(runner_cases):
    """The pages of those cases, each once, in page order."""
    pages = []
    for page, _number in runner_cases:
        if not pages or pages[-1] is not page:
            pages.append(page)
    return pages


def _expected_runner_pages() -> dict[str, dict[str, list[int]]]:
    """Each .md page with a block to run or save -> the fence lines of those blocks, and
    of the output samples compared with them."""
    expected = {}
    for rel in sorted(_walk_md_files(REPO_ROOT)):
        if not rel.endswith(".md"):
            continue  # a template's rendered page runs instead
        blocks = _blocks(_read(rel))
        runs = [block["line"] for block in blocks if _runs(block)]
        compared = _compared(blocks)
        session = [
            block["line"]
            for block in blocks
            if _runs(block) or _saves(block) or block["line"] in compared
        ]
        if session:
            expected[rel] = {"runs": runs, "session": session}
    return expected


@pytest.mark.integration
def test_the_runner_runs_every_page_with_an_example(runner_pages):
    expected = _expected_runner_pages()
    got = {page.rel for page in runner_pages}
    assert got == set(expected), (
        f"pages with examples the runner skips: {sorted(set(expected) - got)}\n"
        f"pages it runs with no example: {sorted(got - set(expected))}"
    )
    for page in runner_pages:
        assert [b.fence_line for b in runner.runnable_blocks(page)] == expected[
            page.rel
        ]["runs"], page.rel
        assert [b.fence_line for b in runner.session_blocks(page)] == expected[
            page.rel
        ]["session"], page.rel


def _compared_sample_problems(runner_pages, compared_samples) -> tuple[int, list[str]]:
    """How many samples ``compared_samples`` (the runner's) compares on the pages, and
    where that differs from the count here: a page whose compared samples are not the
    ones counted, or a total under the floor, which is COMPARED_SAMPLES_FLOOR or the
    number of samples counted, whichever is higher."""
    problems = []
    total = counted = 0
    for page in runner_pages:
        expected = _compared(_blocks(_read(page.rel)))
        samples = compared_samples(page)
        got = [b.fence_line for b in page.blocks if id(b) in samples]
        total += len(got)
        counted += len(expected)
        if got != expected:
            problems.append(
                f"{page.rel}: the runner compares the samples at lines {got}, but "
                f"the samples after a runnable block are at {expected}"
            )
    floor = max(COMPARED_SAMPLES_FLOOR, counted)
    if total < floor:
        problems.append(
            f"the runner compares {total} output samples, down from {floor}. If that "
            "is deliberate, lower COMPARED_SAMPLES_FLOOR or remove the markers in the "
            "same commit, and say which samples stopped being compared and why."
        )
    return total, problems


@pytest.mark.integration
def test_the_runner_compares_every_output_sample(runner_pages):
    total, problems = _compared_sample_problems(runner_pages, runner.compared_samples)
    assert not problems, problems
    assert total >= COMPARED_SAMPLES_FLOOR


@pytest.mark.integration
def test_a_sample_the_runner_stops_comparing_fails_the_count(runner_pages):
    """The planted defect for the count above: a runner that drops one sample, and one
    that compares none."""
    first = next(
        page for page in runner_pages if len(runner.compared_samples(page)) > 0
    )

    def drop_one(page):
        samples = dict(runner.compared_samples(page))
        if page is first:
            samples.pop(next(iter(samples)))
        return samples

    _total, problems = _compared_sample_problems(runner_pages, drop_one)
    assert any(problem.startswith(f"{first.rel}:") for problem in problems), problems
    assert any("output samples, down from" in problem for problem in problems)
    total, problems = _compared_sample_problems(runner_pages, lambda page: {})
    assert total == 0
    assert any("down from" in problem for problem in problems), problems


@pytest.mark.integration
def test_every_output_marker_is_compared_or_reported(corpus, pages):
    """A sample marker the runner does not compare is reported by the marker check, so
    no marker can sit on a page without one of the two looking at it."""
    reported = {
        (finding.path, finding.line)
        for finding in checks.check_markers(corpus, gate.REPO_ROOT)
        if "marked output but follows no run block" in finding.message
    }
    unchecked = []
    marked = 0
    for page in pages:
        blocks = _blocks(_read(page.rel))
        compared = set(_compared(blocks))
        for block in filter(_is_sample, blocks):
            marked += 1
            # The marker is on the line above the fence.
            at_marker = (page.rel, block["line"] - 1)
            if block["line"] not in compared and at_marker not in reported:
                unchecked.append(f"{page.rel}:{block['line']}")
    assert not unchecked, (
        f"{len(unchecked)} of {marked} output samples are neither compared nor "
        f"reported: {unchecked}"
    )


def seed_lines_on_run_pages(directory: Path = SEED_DIR) -> int:
    """How many lines of the illustrative seed sit on a page the runner runs.

    Read here, from the files, and not through scripts/docs_checks.py, so the floor that
    follows does not move with a change to the seed's reader. A line is
    ``<page path>`` TAB ``<reason>``, and the runner runs a ``.md`` page: a
    ``.md.template`` is a source the rendered page is made from, and its blocks run on
    the page. A ``runner=none: `` line is not counted: converting that marker hands the
    pipeline to a CI runner, which is no block the docs runner executes. A bare
    ``save-as=`` line is counted: the block runs once it is converted.
    """
    if not directory.is_dir():
        return 0
    count = 0
    for path in sorted(directory.iterdir()):
        if path.suffix != ".tsv":
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            page, _tab, text = line.partition("\t")
            if page.endswith(".md.template") or text.startswith(CI_RUNNER_LINE):
                continue
            if page:
                count += 1
    return count


def executed_blocks_floor(seed_lines_on_run_pages_now: int) -> int:
    """The blocks the runner must execute, given the seed as it is now.

    The runner executed EXECUTED_BLOCKS_AT_MAIN when the seed held
    SEED_LINES_ON_RUN_PAGES_AT_MAIN lines on pages it runs. A converting commit makes
    a marked block run and deletes its line, so each line that is gone adds a block the
    runner executes. The floor rises by one for each, with no number to edit in the
    commit that converts. A line deleted with its block, not converted, is the one thing
    the seed cannot tell, so that commit says so in SEED_LINES_RETIRED_NOT_RUN. Blocks
    added that run are the other, and EXECUTED_BLOCKS_ADDED_SINCE_MAIN counts them, less
    the blocks with no marker that ran and were deleted, which have no seed line.
    """
    converted = SEED_LINES_ON_RUN_PAGES_AT_MAIN - seed_lines_on_run_pages_now
    return (
        EXECUTED_BLOCKS_AT_MAIN
        + converted
        - SEED_LINES_RETIRED_NOT_RUN
        + EXECUTED_BLOCKS_ADDED_SINCE_MAIN
    )


def executed_blocks_problems(
    executed: int, seed_lines_on_run_pages_now: int
) -> list[str]:
    """What is wrong with the count of executed blocks, given the seed as it is now.

    The count must equal its floor. Below it, a block stopped running; above it, the
    floor has slack, and slack hides a block deleted instead of converted: blocks added
    earlier keep the count over a floor that has since risen by the deleted ones.
    """
    floor = executed_blocks_floor(seed_lines_on_run_pages_now)
    if executed == floor:
        return []
    if executed > floor:
        return [
            (
                f"the runner executes {executed} blocks, {executed - floor} more than "
                f"the {floor} the counters account for. Blocks that run were added: "
                "raise EXECUTED_BLOCKS_ADDED_SINCE_MAIN by "
                f"{executed - floor} in the same commit. Leaving the slack lets a block "
                "that is deleted instead of converted go unseen."
            )
        ]
    return [
        (
            f"the runner executes {executed} blocks, down from {floor}: the "
            f"{EXECUTED_BLOCKS_AT_MAIN} it ran at main, and one more for each line the "
            "illustrative seed has lost "
            f"({SEED_LINES_ON_RUN_PAGES_AT_MAIN} sat on pages it runs then, "
            f"{seed_lines_on_run_pages_now} do now). A marked block that is converted "
            "runs. One that was deleted instead lost its seed line and stopped "
            "running: raise SEED_LINES_RETIRED_NOT_RUN by one for each, in the same "
            "commit, with the reason in its message. A block with no marker that ran "
            "and was deleted lost no seed line, so that counter is not its own: lower "
            "EXECUTED_BLOCKS_ADDED_SINCE_MAIN by one for each, in the same commit, "
            "with the reason in its message."
        )
    ]


def executed_blocks(pages, active) -> int:
    """How many blocks the runner executes: those in a lane that a workflow runs.

    A block in a lane with no leg is unrun, however it is marked. Nothing starts that
    lane, so counting its blocks would raise the floor for blocks that never ran.
    """
    return sum(
        len(runner.runnable_blocks(page, lane))
        for page in pages
        for lane in sorted(active)
    )


@pytest.mark.integration
def test_the_runner_runs_no_fewer_examples_than_it_did(runner_pages):
    executed = executed_blocks(runner_pages, checks.active_docs_lanes(REPO_ROOT))
    assert len(runner_pages) >= RUNNABLE_PAGES_FLOOR, (
        f"{len(runner_pages)} pages have a runnable example, down from "
        f"{RUNNABLE_PAGES_FLOOR}. If that is deliberate, lower RUNNABLE_PAGES_FLOOR in "
        "the same commit and say which examples stopped running and why."
    )
    problems = executed_blocks_problems(executed, seed_lines_on_run_pages())
    assert not problems, problems


# ---------------------------------------------------------------------------
# Lanes: each block runs in one lane, and a lane no workflow runs runs nothing
# ---------------------------------------------------------------------------


def _lane_of(block: dict) -> str | None:
    """The lane a block of the corpus runs in, from its marker's needs= and the registry.

    None is a needs= that no single lane serves. The page is read as text here, not
    through the docs parser, so a block the parser loses is lost on one side only.
    """
    marker = block["marker"]
    needs = None if marker is None else marker[1].get("needs")
    if needs is None:
        return checks.DOC_BASE_LANE
    return checks.lane_for_needs(item.strip() for item in needs.split(","))


def _lane_counts(pages) -> dict[str | None, int]:
    """The runnable blocks of ``pages`` by lane, counted from the text of each page."""
    counts: dict[str | None, int] = {}
    for page in pages:
        for block in _blocks(_read(page.rel)):
            if _runs(block):
                lane = _lane_of(block)
                counts[lane] = counts.get(lane, 0) + 1
    return counts


@pytest.mark.integration
def test_every_block_the_runner_runs_is_in_exactly_one_lane(runner_pages):
    """The per-lane counts add up to the total: no block is in two lanes or in none."""
    counted = _lane_counts(runner_pages)
    total = sum(len(runner.runnable_blocks(page)) for page in runner_pages)
    assert total > 100, f"{total} runnable blocks; nothing to compare"
    assert None not in counted, f"{counted.get(None)} blocks that no lane serves"
    assert sum(counted.values()) == total
    for lane in checks.DOC_LANES:
        per_page = [len(runner.runnable_blocks(page, lane)) for page in runner_pages]
        assert counted.get(lane, 0) == sum(per_page), lane


def _session_count(blocks: list[dict]) -> int:
    """How many sessions a page's examples run in, counted from the page's blocks.

    A session starts at the first block the runner runs or saves, at a block marked
    fresh, and at a block on another fixture than the session in use. That is the rule
    the runner had before lanes, restated here. A change of lane is one more start, and
    no page of the corpus has one.
    """
    compared = set(_compared(blocks))
    count, fixture = 0, None
    for block in blocks:
        if block["line"] in compared or not (_runs(block) or _saves(block)):
            continue
        marker = block["marker"]
        keys = {} if marker is None else marker[1]
        block_fixture = keys.get("fixture", checks.DEFAULT_FIXTURE)
        if fixture is None or "fresh" in keys or block_fixture != fixture:
            count += 1
            fixture = block_fixture
    return count


@pytest.mark.integration
def test_the_collected_sessions_cover_every_session_the_per_page_run_had(
    runner_cases, runner_pages
):
    """The examples test is one case for each session of a page, not one for each page.
    In the base lane, which holds every block today, the cases of a page are its
    sessions as the per-page run had them, from the first to the last."""
    collected: dict[str, list[int]] = {}
    for page, number in runner_cases:
        collected.setdefault(page.rel, []).append(number)
    assert sorted(collected) == sorted(page.rel for page in runner_pages)
    for page in runner_pages:
        expected = _session_count(_blocks(_read(page.rel)))
        assert expected > 0, page.rel
        assert collected[page.rel] == list(range(1, expected + 1)), page.rel
    assert len(runner_cases) > len(runner_pages), "no page has more than one session"


LANES_PAGE = """\
```bash
echo base one
```

<!-- doctest: run needs=network fresh -->
```bash
echo online one
```

<!-- doctest: run fresh -->
```bash
echo base two
```
"""

LANES_WORKFLOW = """\
name: planted
on: [push]
jobs:
  docs-examples:
    runs-on: ubuntu-latest
    steps:
      - run: uv run pytest tests/integration/docs --run-integration
"""

ONLINE_JOB = """\
  online:
    runs-on: ubuntu-latest
    env:
      ASH_DOCS_LANE: docs-examples-online
    steps:
      - run: uv run pytest tests/integration/docs --run-integration
"""


def _planted_lanes(root: Path, *, online_leg: bool):
    """A page whose middle block needs the network, under a root that has the workflows
    of a checkout: the base lane's leg, and the online lane's too with ``online_leg``."""
    workflows = root / ".github" / "workflows"
    workflows.mkdir(parents=True)
    text = LANES_WORKFLOW + (ONLINE_JOB if online_leg else "")
    (workflows / "ci.yml").write_text(text, encoding="utf-8")
    path = root / "page.md"
    path.write_text(LANES_PAGE, encoding="utf-8")
    return checks.parse_page(path, root)


@pytest.mark.unit
def test_a_block_that_needs_the_network_counts_in_the_online_lane(tmp_path):
    page = _planted_lanes(tmp_path, online_leg=False)
    counts = {
        lane: len(runner.runnable_blocks(page, lane)) for lane in checks.DOC_LANES
    }
    assert counts[checks.DOC_BASE_LANE] == 2
    assert counts["docs-examples-online"] == 1
    assert sum(counts.values()) == len(runner.runnable_blocks(page)) == 3


@pytest.mark.unit
def test_a_lane_with_no_leg_counts_its_blocks_as_unrun(tmp_path):
    page = _planted_lanes(tmp_path, online_leg=False)
    active = checks.active_docs_lanes(tmp_path)
    assert active == frozenset({checks.DOC_BASE_LANE})
    assert executed_blocks([page], active) == 2

    other = tmp_path / "with-a-leg"
    page = _planted_lanes(other, online_leg=True)
    active = checks.active_docs_lanes(other)
    assert active == frozenset({checks.DOC_BASE_LANE, "docs-examples-online"})
    assert executed_blocks([page], active) == 3


@pytest.mark.unit
@pytest.mark.parametrize("delta", [0, -1, 1, 3])
def test_the_executed_count_is_checked_from_both_sides(delta):
    """A floor read from one side only has slack: blocks added since main raise the count
    over it, and a block deleted instead of converted then hides in that slack. So a
    count above the floor is as much a failure as one below it, and each names the
    counter that accounts for the difference."""
    now = SEED_LINES_ON_RUN_PAGES_AT_MAIN - 2
    executed = executed_blocks_floor(now) + delta

    problems = executed_blocks_problems(executed, now)

    if delta == 0:
        assert problems == []
    elif delta < 0:
        assert len(problems) == 1
        assert "SEED_LINES_RETIRED_NOT_RUN" in problems[0]
    else:
        assert len(problems) == 1
        assert "EXECUTED_BLOCKS_ADDED_SINCE_MAIN" in problems[0]


@pytest.mark.unit
def test_a_count_below_the_floor_names_the_counter_each_kind_of_deleted_block_moves():
    """A count below its floor is a block that stopped running, and the numbers cannot
    say which kind. A marked block that was deleted instead of converted lost its seed
    line, and SEED_LINES_RETIRED_NOT_RUN, which counts seed lines, is raised for it. A
    block with no marker that ran and was deleted lost no seed line, so the counter for
    it is EXECUTED_BLOCKS_ADDED_SINCE_MAIN, lowered by the blocks removed. The message
    says each beside its own kind, so an author who deleted an unmarked block is not
    sent to put a seed line on the books that never existed."""
    now = SEED_LINES_ON_RUN_PAGES_AT_MAIN - 2
    executed = executed_blocks_floor(now) - 1

    (message,) = executed_blocks_problems(executed, now)

    assert "lower EXECUTED_BLOCKS_ADDED_SINCE_MAIN" in message
    marked, _, unmarked = message.partition("A block with no marker")
    assert "raise SEED_LINES_RETIRED_NOT_RUN" in marked
    assert "EXECUTED_BLOCKS_ADDED_SINCE_MAIN" not in marked
    assert "lower EXECUTED_BLOCKS_ADDED_SINCE_MAIN" in unmarked
    assert "SEED_LINES_RETIRED_NOT_RUN" not in unmarked


@pytest.mark.unit
def test_a_deleted_block_cannot_hide_behind_blocks_added_earlier():
    """Three blocks that run are added, so the runner executes three more than the floor
    says. Two marked blocks are then deleted with their seed lines instead of converted:
    the floor rises by two and stays under the count, so a floor read from one side
    passes. Read from both sides, each change has to raise the counter that accounts for
    it."""
    accounted = executed_blocks_floor(SEED_LINES_ON_RUN_PAGES_AT_MAIN)
    executed = accounted + 3

    assert executed_blocks_problems(executed, SEED_LINES_ON_RUN_PAGES_AT_MAIN) != []
    assert executed_blocks_problems(executed, SEED_LINES_ON_RUN_PAGES_AT_MAIN - 2) != []


@pytest.mark.unit
def test_a_seed_line_of_a_pipeline_no_runner_runs_does_not_move_the_floor(tmp_path):
    """Converting a ``runner=none`` pipeline hands it to a CI runner, which the count of
    blocks the docs runner executes does not include. A shell or Python block saved and
    not run is one that runs once converted, so its line counts."""
    (tmp_path / "docs%2Fa.md.tsv").write_text(
        "docs/a.md\tneeds Docker\n"
        "docs/a.md\trunner=none: needs a token\n"
        "docs/a.md\tsave-as=tools/check.sh\n",
        encoding="utf-8",
    )

    assert seed_lines_on_run_pages(tmp_path) == 2


@pytest.mark.unit
def test_every_seed_line_that_is_gone_raises_the_executed_floor_by_one():
    """The step is what is pinned, not the floor itself: SEED_LINES_RETIRED_NOT_RUN and
    EXECUTED_BLOCKS_ADDED_SINCE_MAIN move the floor, and a commit that raises either
    as the contributor page asks must not turn this red."""
    full = SEED_LINES_ON_RUN_PAGES_AT_MAIN

    assert executed_blocks_floor(full - 1) - executed_blocks_floor(full) == 1
    assert executed_blocks_floor(0) - executed_blocks_floor(full) == full


@pytest.mark.unit
def test_a_seed_line_that_sits_on_a_template_does_not_move_the_floor(tmp_path):
    (tmp_path / "docs%2Fa.md.tsv").write_text(
        "docs/a.md\tneeds Docker\ndocs/a.md\tneeds Docker\n", encoding="utf-8"
    )
    (tmp_path / "docs%2Fa.md.template.tsv").write_text(
        "docs/a.md.template\tneeds Docker\n", encoding="utf-8"
    )
    (tmp_path / "notes.txt").write_text("docs/b.md\tx\n", encoding="utf-8")

    assert seed_lines_on_run_pages(tmp_path) == 2
    assert seed_lines_on_run_pages(tmp_path / "missing") == 0


@pytest.mark.integration
def test_the_seed_this_floor_reads_is_in_this_checkout_and_has_not_grown():
    """A missing seed would read as every line converted, and the floor would fail on
    the runner. This says why first, and that the count never exceeds main's."""
    assert SEED_DIR.is_dir(), f"{SEED_DIR} is gone; the executed-block floor reads it"
    now = seed_lines_on_run_pages()
    assert 0 <= now <= SEED_LINES_ON_RUN_PAGES_AT_MAIN, (
        f"{now} seed lines sit on pages the runner runs; main had "
        f"{SEED_LINES_ON_RUN_PAGES_AT_MAIN}, and the seed only shrinks"
    )


# ---------------------------------------------------------------------------
# The second count can disagree
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_fence_count_sees_what_the_parser_must_not_lose():
    """Indented fences, tildes and longer fences count; inline code and markers do not."""
    page = """\
# Page

1. A step:

    ```bash
    echo indented
    ```

!!! note "Admonition"
    <!-- doctest: illustrative reason="needs Docker" -->
    ```bash
    docker run x
    ```

~~~yaml
a: 1
~~~

<!-- doctest: run expect-exit=2 -->
````python
print('```')
````

```not a fence` because of the backtick

<!-- doctest: save-as=app.py -->
```python
print('saved')
```

```bash
never closed"""
    blocks = _blocks(page)
    assert [b["line"] for b in blocks] == [5, 11, 15, 20, 27, 31]
    assert [b["lang"] for b in blocks] == [
        "bash",
        "bash",
        "yaml",
        "python",
        "python",
        "bash",
    ]
    assert [_runs(b) for b in blocks] == [True, False, False, True, False, False]
    assert [_saves(b) for b in blocks] == [False, False, False, False, True, False]
    assert blocks[-1]["closed"] is False


SAMPLES_PAGE = """\
```bash
echo compared
```

<!-- doctest: output -->
```text
compared
```

<!-- doctest: output -->
```text
follows a sample, so not compared
```

<!-- doctest: illustrative reason="needs Docker" -->
```bash
docker ps
```

<!-- doctest: output -->
```text
follows a block that is not run
```

```python
print("compared too")
```

<!-- doctest: output -->
```console
a marker on a shell block is not a sample
```
"""


@pytest.mark.unit
def test_the_sample_count_sees_only_samples_after_a_run_block():
    blocks = _blocks(SAMPLES_PAGE)
    assert [b["line"] for b in blocks if _is_sample(b)] == [6, 11, 21]
    assert _compared(blocks) == [6]


@pytest.mark.unit
def test_the_runner_compares_the_samples_counted_here_on_that_page(tmp_path):
    """Control for the count above, through the docs parser and the runner, and the
    marker check reports the two samples that are not compared."""
    path = tmp_path / "page.md"
    path.write_text(SAMPLES_PAGE, encoding="utf-8")
    page = checks.parse_page(path, tmp_path)
    compared = runner.compared_samples(page)
    assert [b.fence_line for b in page.blocks if id(b) in compared] == [6]
    reported = [
        finding.line
        for finding in checks.check_markers([path], tmp_path)
        if "marked output but follows no run block" in finding.message
    ]
    assert reported == [10, 20]


@pytest.mark.unit
def test_the_parser_agrees_with_the_fence_count_on_that_page(tmp_path):
    """Control for the comparison above: the same page, through the docs parser."""
    path = tmp_path / "page.md"
    path.write_text(
        "1. A step:\n\n    ```bash\n    echo indented\n    ```\n\n~~~yaml\na: 1\n~~~\n",
        encoding="utf-8",
    )
    page = checks.parse_page(path, tmp_path)
    assert (
        [b.fence_line for b in page.blocks]
        == [b["line"] for b in _blocks(path.read_text(encoding="utf-8"))]
        == [3, 7]
    )
