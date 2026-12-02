# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""scripts/_contributors_block.py: the README's contributors list, rendered from data.

README.md and README.md.template each carry one generated block, ``contributors``: an
HTML table of profile pictures and names, each linked to a GitHub profile. The renderer
under test builds it from docs/data/contributors.json and from nothing else. It reads no
network, no git history and no clock, so a run gives the same bytes everywhere and the
pre-commit hook and the docs gate can run it offline. scripts/refresh_contributors.py is
the one script that reads GitHub (tests/unit/test_refresh_contributors.py).

What could go wrong, and is therefore asserted
----------------------------------------------
A renderer that accepted any file would pass every positive case below, so the refusals
come first: an empty file, a list with nobody in it (which would erase the section), a
malformed entry, a picture or profile URL that is not the one the numeric id and the
login give, a duplicate. Each is refused in plain words that name the file and the entry,
and refuses before anything is written.

Then the output: the exact table, eight cells to a row, the order, the fall back to the
login for a person with no name, the escaping of a name that holds markup or the template
placeholder, and that a bot never reaches the page. The expected text is spelled out here
and never read from the renderer, so a mutated renderer cannot agree with its own test.

Last, the drift cases on a planted tree and on the real one: writing fills both the page
and its template with the same bytes and touches nothing outside the markers, checking
writes nothing and names the block, and the committed README and template each carry
exactly one contributors block whose lines are what the committed data renders to.

Constraints
-----------
Nothing here touches the real README except the tests that name it. The scripts load when
a test asks for them, so a missing script fails the tests that need it and does not stop
the run at collection.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
RENDERER = SCRIPTS / "_contributors_block.py"
GATE = SCRIPTS / "verify_docs_freshness.py"
DATA = REPO_ROOT / "docs" / "data" / "contributors.json"

GENERATOR = "scripts/_contributors_block.py"
BEGIN = f"<!-- BEGIN generated: contributors ({GENERATOR}) -->"
END = "<!-- END generated: contributors -->"
FIX = "uv run --no-project --python 3.13 python scripts/_contributors_block.py --fix"
REPOSITORY = "awslabs/automated-security-helper"
GATE_LABEL = "README contributors block matches its data file"

_MODULES: dict[str, object] = {}


def _load(name: str, path: Path):
    """Import a script by path, once; ``scripts/`` is not a package."""
    if name not in _MODULES:
        if str(SCRIPTS) not in sys.path:
            sys.path.insert(0, str(SCRIPTS))
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None, path
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        _MODULES[name] = module
    return _MODULES[name]


def renderer():
    return _load("ash_contributors_block_under_test", RENDERER)


def library():
    return _load(
        "ash_generated_blocks_for_contributors", SCRIPTS / "_generated_blocks.py"
    )


# ---------------------------------------------------------------------------
# The data a test plants, and the output it expects, written out by hand
# ---------------------------------------------------------------------------


def entry(login: str, github_id: int, name: str | None, contributions: int) -> dict:
    return {
        "login": login,
        "id": github_id,
        "name": name,
        "avatar_url": f"https://avatars.githubusercontent.com/u/{github_id}?v=4",
        "profile_url": f"https://github.com/{login}",
        "contributions": contributions,
    }


ALICE = entry("alice", 1001, "Alice Example", 120)
BOB = entry("bob-dev", 2002, None, 45)
CAROL = entry("carol", 3003, 'Carol <C> & "Co"', 45)
#: The shape the GitHub API gives a bot, which the data file never holds on purpose.
DEPENDABOT = {
    "login": "dependabot[bot]",
    "id": 49699333,
    "name": None,
    "avatar_url": "https://avatars.githubusercontent.com/in/29110?v=4",
    "profile_url": "https://github.com/apps/dependabot",
    "contributions": 900,
}
ACTIONS_BOT = {**DEPENDABOT, "login": "github-actions[bot]", "id": 41898282}


def document(*entries: dict, **extra) -> dict:
    return {"contributors": list(entries), "repository": REPOSITORY, **extra}


def text_of(planted: object) -> str:
    """A data file as the formatter hook leaves it: sorted keys, two spaces, ASCII."""
    return json.dumps(planted, indent=2, sort_keys=True) + "\n"


def td(login: str, github_id: int, label: str) -> str:
    """One cell, written the way the design gives it and not by the renderer."""
    return (
        '<td align="center" valign="top" width="12.5%">'
        f'<a href="https://github.com/{login}">'
        f'<img src="https://avatars.githubusercontent.com/u/{github_id}?v=4&s=64" '
        f'width="64" height="64" alt="{label}"></a>'
        f"<br><sub><b>{label}</b></sub></td>"
    )


ALICE_CELL = (
    '<td align="center" valign="top" width="12.5%"><a href="https://github.com/alice">'
    '<img src="https://avatars.githubusercontent.com/u/1001?v=4&s=64" width="64" '
    'height="64" alt="Alice Example"></a><br><sub><b>Alice Example</b></sub></td>'
)


def render(*entries: dict) -> list[str]:
    module = renderer()
    return module.render_block(module.parse_contributors(text_of(document(*entries))))


def cells(block: list[str]) -> list[str]:
    return [line.strip() for line in block if line.startswith("    <td")]


def rows(block: list[str]) -> list[list[str]]:
    found: list[list[str]] = []
    for line in block:
        if line == "  <tr>":
            found.append([])
        elif line.startswith("    <td"):
            found[-1].append(line.strip())
    return found


TEMPLATE = f"""# Title

Install version {{{{VERSION}}}} today.

## Contributors

Written by hand, above the block.

{BEGIN}
{END}

## Documentation

Written by hand, below the block.
"""
PAGE = TEMPLATE.replace("{{VERSION}}", "3.9.9")


def plant_tree(root: Path, entries: list[dict], *, filled: bool = False) -> None:
    """A tree with the data file, a README and the template it is rendered from."""
    (root / "docs" / "data").mkdir(parents=True)
    (root / "docs" / "data" / "contributors.json").write_text(
        text_of(document(*entries)), encoding="utf-8", newline="\n"
    )
    (root / "README.md.template").write_text(TEMPLATE, encoding="utf-8", newline="\n")
    (root / "README.md").write_text(PAGE, encoding="utf-8", newline="\n")
    if filled:
        assert renderer().main(["--fix"], root=root) == 0


def read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


# ---------------------------------------------------------------------------
# The block
# ---------------------------------------------------------------------------


def test_one_cell_is_exactly_the_cell_the_design_gives():
    assert cells(render(ALICE)) == [ALICE_CELL]


def test_the_block_is_the_html_table_the_design_calls_for():
    block = render(BOB, CAROL, ALICE)

    assert block == [
        "<table>",
        "  <tr>",
        f"    {td('alice', 1001, 'Alice Example')}",
        f"    {td('bob-dev', 2002, 'bob-dev')}",
        f"    {td('carol', 3003, 'Carol &lt;C&gt; &amp; &quot;Co&quot;')}",
        "  </tr>",
        "</table>",
    ]


def test_a_contributor_with_no_name_is_shown_under_the_login():
    (cell,) = cells(render(BOB))

    assert 'alt="bob-dev"' in cell
    assert "<sub><b>bob-dev</b></sub>" in cell
    assert "null" not in cell and "None" not in cell


def test_the_picture_is_the_numeric_id_form_and_never_the_login_form():
    block = "\n".join(render(ALICE, BOB, CAROL))

    for github_id in (1001, 2002, 3003):
        assert (
            f'src="https://avatars.githubusercontent.com/u/{github_id}?v=4&s=64"'
            in block
        )
    assert block.count("<img ") == 3
    assert "github.com/alice.png" not in block
    assert ".png" not in block


def test_each_cell_links_to_the_github_profile_of_its_login():
    block = "\n".join(render(ALICE, BOB))

    assert '<a href="https://github.com/alice">' in block
    assert '<a href="https://github.com/bob-dev">' in block


@pytest.mark.parametrize("count", [1, 7, 8, 9, 16, 17])
def test_a_row_holds_eight_cells(count):
    people = [entry(f"user{n:03d}", 5000 + n, None, 1000 - n) for n in range(count)]

    sizes = [len(row) for row in rows(render(*people))]

    want = [8] * (count // 8) + ([count % 8] if count % 8 else [])
    assert sizes == want


def test_people_are_listed_by_contributions_and_then_by_login():
    people = [
        entry("zed", 1, None, 5),
        entry("Amy", 2, None, 5),
        entry("bob", 3, None, 9),
        entry("amy2", 4, None, 5),
    ]
    module = renderer()

    listed = module.parse_contributors(text_of(document(*people)))

    assert [person.login for person in listed] == ["bob", "Amy", "amy2", "zed"]


def test_the_order_does_not_depend_on_the_order_of_the_file():
    forward = render(ALICE, BOB, CAROL)

    assert render(CAROL, ALICE, BOB) == forward
    assert render(BOB, CAROL, ALICE) == forward


def test_a_bot_never_reaches_the_page():
    block = render(ALICE, DEPENDABOT, ACTIONS_BOT)
    text = "\n".join(block)

    assert len(cells(block)) == 1
    for word in ("[bot]", "dependabot", "github-actions", "49699333", "41898282"):
        assert word not in text, word


def test_markup_in_a_name_is_escaped_in_the_picture_text_and_the_label():
    planted = entry("tom", 77, 'Tom "T" <b>x</b> & Co', 3)

    (cell,) = cells(render(planted))

    label = "Tom &quot;T&quot; &lt;b&gt;x&lt;/b&gt; &amp; Co"
    assert f'alt="{label}"' in cell
    assert f"<sub><b>{label}</b></sub>" in cell
    assert "<b>x</b>" not in cell


def test_an_apostrophe_and_a_letter_outside_ascii_are_kept_as_text():
    accented = f"Jos{chr(0xE9)}"
    planted = entry("obrien", 78, f"Conor O'Brien-{accented}", 3)

    (cell,) = cells(render(planted))

    assert f"Conor O&#x27;Brien-{accented}" in cell


def test_the_placeholders_a_template_is_rendered_with_never_reach_the_page():
    """A name of ``{{VERSION}}`` would make the library refuse the whole block, so the
    braces are written as character references, which a browser shows the same."""
    planted = entry("braces", 79, "{{VERSION}} {{RELEASE}}", 3)

    block = render(planted)

    text = "\n".join(block)
    assert "{{" not in text and "}}" not in text
    assert "&#123;&#123;VERSION&#125;&#125;" in text


def test_the_block_has_no_blank_line():
    """A blank line ends an HTML block, and the indented rows after it would be code."""
    block = render(ALICE, BOB, CAROL)

    assert block
    assert all(line.strip() for line in block)


def test_a_tree_with_only_the_data_and_the_readme_is_enough_to_render(tmp_path):
    """Nothing but the two files is read: no git directory, no network, no config."""
    plant_tree(tmp_path, [ALICE, BOB])

    assert renderer().main(["--check"], root=tmp_path) == 1
    assert renderer().main(["--fix"], root=tmp_path) == 0
    assert renderer().main(["--check"], root=tmp_path) == 0


# ---------------------------------------------------------------------------
# The data file, and what it is refused for
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "said"),
    [
        pytest.param("", "is empty", id="zero-bytes"),
        pytest.param("  \n\n", "is empty", id="only-white-space"),
        pytest.param("{", "not valid JSON", id="cut-off"),
        pytest.param("[]", "`contributors` list", id="a-bare-list"),
        pytest.param("{}", "`contributors` list", id="no-list"),
        pytest.param('{"contributors": {}}', "`contributors` list", id="not-a-list"),
        pytest.param('{"contributors": []}', "lists no contributors", id="nobody"),
        pytest.param(
            text_of(document(DEPENDABOT, ACTIONS_BOT)),
            "lists no contributors",
            id="only-bots",
        ),
    ],
)
def test_a_data_file_with_nobody_in_it_is_refused_in_plain_words(text, said):
    module = renderer()

    with pytest.raises(module.DataError) as caught:
        module.parse_contributors(text)

    message = str(caught.value)
    assert said in message, message
    assert "docs/data/contributors.json" in message
    for jargon in ("Traceback", "KeyError", "JSONDecodeError", "TypeError"):
        assert jargon not in message, message


def _without(key: str):
    def edit(planted: dict) -> None:
        del planted["contributors"][0][key]

    return edit


def _set(key: str, value: object):
    def edit(planted: dict) -> None:
        planted["contributors"][0][key] = value

    return edit


def _extra_key(planted: dict) -> None:
    planted["contributors"][0]["email"] = "someone@example.com"


def _twice(planted: dict) -> None:
    """A valid entry on its own, whose login is alice's with another case."""
    planted["contributors"].append(entry("ALICE", 9, None, 3))


def _same_id(planted: dict) -> None:
    """A valid entry on its own, with the numeric id alice has."""
    planted["contributors"].append(entry("bobby", ALICE["id"], None, 2))


def _top_level_key(planted: dict) -> None:
    planted["generated_at"] = "2026-11-27T00:00:00Z"


def _seeded_other(planted: dict) -> None:
    planted["seeded"] = "by-hand"


REFUSED = {
    "a missing key": (_without("login"), "is missing"),
    "a key the file does not use": (_extra_key, "keys the file does not use"),
    "a login with a slash in it": (_set("login", "a/b"), "login must be"),
    "a login that is not text": (_set("login", 7), "login must be"),
    "an id given as text": (_set("id", "1001"), "id must be"),
    "an id that is true": (_set("id", True), "id must be"),
    "an id of zero": (_set("id", 0), "id must be"),
    "a name with a space around it": (_set("name", " Alice"), "name must be"),
    "a name with two spaces in it": (_set("name", "Alice  Example"), "name must be"),
    "a blank name": (_set("name", ""), "name must be"),
    "a name with a control character": (_set("name", "Al\x07ice"), "name must be"),
    "a name that is a number": (_set("name", 5), "name must be"),
    "a picture named by the login": (
        _set("avatar_url", "https://github.com/alice.png"),
        "avatar_url must be",
    ),
    "a picture of another id": (
        _set("avatar_url", "https://avatars.githubusercontent.com/u/9?v=4"),
        "avatar_url must be",
    ),
    "a profile on another host": (
        _set("profile_url", "https://example.invalid/alice"),
        "profile_url must be",
    ),
    "a profile that runs script": (
        _set("profile_url", "javascript:alert(1)"),
        "profile_url must be",
    ),
    "no contributions": (_set("contributions", 0), "contributions must be"),
    "contributions given as text": (
        _set("contributions", "5"),
        "contributions must be",
    ),
    "a login listed twice": (_twice, "listed twice"),
    "an id listed twice": (_same_id, "listed twice"),
    "a key at the top the file does not use": (
        _top_level_key,
        "keys the file does not use",
    ),
    "a seeded note that is not the one the fallback writes": (
        _seeded_other,
        "`seeded` must be",
    ),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_malformed_data_file_is_refused_naming_the_file_and_the_problem(case):
    edit, said = REFUSED[case]
    planted = document(json.loads(json.dumps(ALICE)), BOB)
    edit(planted)
    module = renderer()

    with pytest.raises(module.DataError) as caught:
        module.parse_contributors(text_of(planted))

    message = str(caught.value)
    assert said in message, message
    assert "docs/data/contributors.json" in message


def test_the_same_planted_file_without_the_edit_is_accepted():
    """Control: each refusal above changes one thing about this file and nothing else."""
    module = renderer()

    listed = module.parse_contributors(text_of(document(ALICE, BOB)))

    assert [person.login for person in listed] == ["alice", "bob-dev"]


def test_a_seeded_note_the_fallback_writes_is_accepted():
    module = renderer()

    listed = module.parse_contributors(
        text_of(document(ALICE, seeded="partial-from-git-log"))
    )

    assert [person.login for person in listed] == ["alice"]


def test_a_refused_file_writes_nothing_and_exits_two(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE])
    (tmp_path / "docs" / "data" / "contributors.json").write_text("", encoding="utf-8")
    before = (read(tmp_path / "README.md"), read(tmp_path / "README.md.template"))

    for mode in ("--check", "--fix"):
        assert renderer().main([mode], root=tmp_path) == 2

        err = capsys.readouterr().err
        assert err.startswith("refused:"), err
        assert "is empty" in err
        assert "Traceback" not in err
    assert (
        read(tmp_path / "README.md"),
        read(tmp_path / "README.md.template"),
    ) == before


def test_a_missing_data_file_is_refused_in_plain_words(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE])
    (tmp_path / "docs" / "data" / "contributors.json").unlink()

    assert renderer().main(["--check"], root=tmp_path) == 2

    assert "does not exist" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Writing and checking agree
# ---------------------------------------------------------------------------


def test_check_names_the_stale_block_in_both_files_and_writes_nothing(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE, BOB])
    before = (read(tmp_path / "README.md"), read(tmp_path / "README.md.template"))

    assert renderer().main(["--check"], root=tmp_path) == 1

    err = capsys.readouterr().err
    assert err.startswith("drift:"), err
    assert "drift: README.md.template: block `contributors`" in err
    assert "drift: README.md: block `contributors`" in err
    assert FIX in err
    assert (
        read(tmp_path / "README.md"),
        read(tmp_path / "README.md.template"),
    ) == before


def test_the_default_mode_reports_and_writes_nothing(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE])
    before = read(tmp_path / "README.md")

    assert renderer().main([], root=tmp_path) == 1

    assert read(tmp_path / "README.md") == before
    assert capsys.readouterr().err.startswith("drift:")


def test_check_and_fix_cannot_be_asked_for_together(tmp_path):
    plant_tree(tmp_path, [ALICE])

    with pytest.raises(SystemExit) as excinfo:
        renderer().main(["--check", "--fix"], root=tmp_path)

    assert excinfo.value.code == 2


def test_fix_fills_the_page_and_its_template_with_the_same_lines(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE, BOB, CAROL])
    body = "\n".join(render(ALICE, BOB, CAROL))

    assert renderer().main(["--fix"], root=tmp_path) == 0

    assert "fixed:" in capsys.readouterr().out
    assert read(tmp_path / "README.md.template") == TEMPLATE.replace(
        f"{BEGIN}\n{END}", f"{BEGIN}\n{body}\n{END}"
    )
    assert read(tmp_path / "README.md") == PAGE.replace(
        f"{BEGIN}\n{END}", f"{BEGIN}\n{body}\n{END}"
    )
    assert "{{VERSION}}" in read(tmp_path / "README.md.template")
    assert "3.9.9" in read(tmp_path / "README.md")


def test_fix_is_idempotent_and_check_agrees_afterwards(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE, BOB], filled=True)
    once = (read(tmp_path / "README.md"), read(tmp_path / "README.md.template"))
    capsys.readouterr()

    assert renderer().main(["--fix"], root=tmp_path) == 0

    assert (read(tmp_path / "README.md"), read(tmp_path / "README.md.template")) == once
    assert "fixed:" not in capsys.readouterr().out
    assert renderer().main(["--check"], root=tmp_path) == 0
    assert capsys.readouterr().out.startswith("ok:")


def test_fix_never_writes_the_data_file(tmp_path):
    plant_tree(tmp_path, [ALICE, BOB])
    data = tmp_path / "docs" / "data" / "contributors.json"
    before = data.read_bytes()

    renderer().main(["--fix"], root=tmp_path)

    assert data.read_bytes() == before


def test_a_hand_edit_inside_the_block_is_drift_and_fix_repairs_it(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE, BOB], filled=True)
    page = tmp_path / "README.md"
    page.write_text(read(page).replace("alice", "mallory", 1), encoding="utf-8")
    capsys.readouterr()

    assert renderer().main(["--check"], root=tmp_path) == 1
    assert "mallory" in capsys.readouterr().err
    assert renderer().main(["--fix"], root=tmp_path) == 0
    assert "mallory" not in read(page)
    assert renderer().main(["--check"], root=tmp_path) == 0


def test_a_page_with_no_markers_is_refused_and_left_as_it_is(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE])
    page = tmp_path / "README.md"
    page.write_text(PAGE.replace(BEGIN, "").replace(END, ""), encoding="utf-8")
    before = read(page)

    for mode in ("--check", "--fix"):
        assert renderer().main([mode], root=tmp_path) == 2
        assert "contributors" in capsys.readouterr().err
    assert read(page) == before


def test_a_second_contributors_block_is_refused(tmp_path, capsys):
    plant_tree(tmp_path, [ALICE])
    page = tmp_path / "README.md"
    page.write_text(read(page) + f"\n{BEGIN}\n{END}\n", encoding="utf-8")

    assert renderer().main(["--check"], root=tmp_path) == 2

    assert "repeated" in capsys.readouterr().err


def test_a_lone_page_with_no_template_is_checked_and_filled_by_itself(tmp_path):
    plant_tree(tmp_path, [ALICE])
    (tmp_path / "README.md.template").unlink()

    assert renderer().main(["--fix"], root=tmp_path) == 0
    assert renderer().main(["--check"], root=tmp_path) == 0
    assert ALICE_CELL in read(tmp_path / "README.md")


# ---------------------------------------------------------------------------
# The committed files
# ---------------------------------------------------------------------------


def _blocks_named_contributors(path: Path) -> list:
    lib = library()
    return [
        block
        for block in lib.parse_blocks(read(path), path.name)
        if block.name == "contributors"
    ]


@pytest.mark.parametrize("name", ["README.md", "README.md.template"])
def test_the_real_readme_carries_exactly_one_contributors_block(name):
    found = _blocks_named_contributors(REPO_ROOT / name)

    assert len(found) == 1, f"{name} holds {len(found)} contributors blocks"
    assert found[0].generator == GENERATOR


@pytest.mark.parametrize("name", ["README.md", "README.md.template"])
def test_the_real_block_is_what_the_committed_data_renders_to(name):
    module = renderer()
    wanted = module.render_block(module.read_contributors(REPO_ROOT))

    (found,) = _blocks_named_contributors(REPO_ROOT / name)

    assert list(found.body) == wanted, f"{name} is stale; run: {FIX}"


def test_the_real_block_sits_under_its_own_heading():
    lines = read(REPO_ROOT / "README.md").split("\n")
    begin = lines.index(BEGIN)
    headings = [line for line in lines[:begin] if line.startswith("#")]

    assert headings[-1] == "## Contributors"
    assert "<details>" not in "\n".join(lines[max(0, begin - 12) : begin])


def test_the_real_check_exits_zero(capsys):
    assert renderer().main(["--check"]) == 0
    assert capsys.readouterr().out.startswith("ok:")


def test_the_committed_data_file_is_in_the_form_the_refresh_writes():
    text = read(DATA)
    planted = json.loads(text)

    assert "\r" not in text
    assert text.endswith("}\n") and not text.endswith("\n\n")
    assert text == json.dumps(planted, indent=2, sort_keys=True) + "\n"
    assert set(planted) <= {"contributors", "repository", "seeded"}
    assert planted["repository"] == REPOSITORY
    if "seeded" in planted:
        assert planted["seeded"] == "partial-from-git-log"


def test_the_committed_data_holds_people_in_render_order_and_no_bot():
    planted = json.loads(read(DATA))["contributors"]
    logins = [person["login"] for person in planted]
    ids = [person["id"] for person in planted]

    assert planted, "the committed data lists nobody"
    assert not [login for login in logins if login.lower().endswith("[bot]")]
    assert len({login.lower() for login in logins}) == len(logins)
    assert len(set(ids)) == len(ids)
    order = [(-person["contributions"], person["login"].lower()) for person in planted]
    assert order == sorted(order)
    for person in planted:
        assert set(person) == {
            "login",
            "id",
            "name",
            "avatar_url",
            "profile_url",
            "contributions",
        }
        assert person["avatar_url"] == (
            f"https://avatars.githubusercontent.com/u/{person['id']}?v=4"
        )
        assert person["profile_url"] == f"https://github.com/{person['login']}"


# ---------------------------------------------------------------------------
# What runs the script, and the script's own promises
# ---------------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
        elif isinstance(node, ast.Try):
            for statement in node.body:
                assert not any(
                    isinstance(inner, (ast.Import, ast.ImportFrom))
                    for inner in ast.walk(statement)
                ), "an import guarded by try promises a fallback that nothing tests"
    return found


def test_the_renderer_needs_only_the_standard_library_and_the_blocks_library():
    """What makes ``uv run --no-project`` safe: outside the project nothing else imports."""
    imported = _imports(RENDERER)

    outside = sorted(
        imported - set(sys.stdlib_module_names) - {"__future__", "_generated_blocks"}
    )
    assert imported, "parsed the wrong script"
    assert not outside, f"{RENDERER.name} imports {outside}"
    assert "automated_security_helper" not in imported


def test_the_renderer_cannot_reach_a_network_a_process_or_a_clock():
    imported = _imports(RENDERER)

    reaching = {
        "socket",
        "ssl",
        "http",
        "urllib",
        "subprocess",
        "requests",
        "time",
        "datetime",
        "random",
        "secrets",
        "uuid",
    }
    assert not imported & reaching, sorted(imported & reaching)


def test_the_commands_the_script_prints_keep_the_project_environment():
    tree = ast.parse(RENDERER.read_text(encoding="utf-8"))
    advice = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and "uv run" in node.value
    ]

    assert advice, "the script no longer prints a uv command; update this test"
    assert not [text for text in advice if "--no-project" not in text], advice


# ---------------------------------------------------------------------------
# The docs gate: a stale block fails it
# ---------------------------------------------------------------------------


def _gate():
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    spec = importlib.util.spec_from_file_location("_ash_docs_gate_contributors", GATE)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_gate_check_can_fail(tmp_path, monkeypatch):
    """The docs freshness gate reports a stale block, and passes a current one.

    Driven through the gate's own function on a planted tree: a block that was never
    filled, a hand edit in the page, a hand edit in the template, a lost marker and an
    empty data file each come back as a finding that names the file, and the filled tree
    comes back empty, so the check is not vacuously failing.
    """
    gate = _gate()
    monkeypatch.setattr(gate, "REPO_ROOT", tmp_path)
    plant_tree(tmp_path, [ALICE, BOB])

    never_filled = gate.check_contributors_block()
    assert len(never_filled) == 2, never_filled
    assert never_filled[0].startswith("README.md.template: block `contributors`")
    assert never_filled[1].startswith("README.md: block `contributors`")

    assert renderer().main(["--fix"], root=tmp_path) == 0
    assert gate.check_contributors_block() == []

    page = tmp_path / "README.md"
    filled = read(page)
    page.write_text(filled.replace("alice", "mallory", 1), encoding="utf-8")
    edited = gate.check_contributors_block()
    assert len(edited) == 1 and edited[0].startswith("README.md: block"), edited
    page.write_text(filled, encoding="utf-8")
    assert gate.check_contributors_block() == []

    template = tmp_path / "README.md.template"
    filled_template = read(template)
    template.write_text(filled_template.replace("bob-dev", "eve", 1), encoding="utf-8")
    edited = gate.check_contributors_block()
    assert len(edited) == 1 and edited[0].startswith("README.md.template: block"), (
        edited
    )
    template.write_text(filled_template, encoding="utf-8")

    page.write_text(filled.replace(END, ""), encoding="utf-8")
    assert gate.check_contributors_block(), "a page that lost its end marker passed"
    page.write_text(filled, encoding="utf-8")

    data = tmp_path / "docs" / "data" / "contributors.json"
    data.write_text("", encoding="utf-8")
    empty = gate.check_contributors_block()
    assert empty and any("is empty" in finding for finding in empty), empty


def test_the_gate_names_the_command_that_repairs_a_stale_block(tmp_path, monkeypatch):
    gate = _gate()
    monkeypatch.setattr(gate, "REPO_ROOT", tmp_path)
    plant_tree(tmp_path, [ALICE])

    findings = gate.check_contributors_block()

    assert all(FIX in finding for finding in findings), findings
