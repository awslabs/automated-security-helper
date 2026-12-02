# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""scripts/refresh_contributors.py: the one script that reads GitHub for the README list.

It asks ``gh api`` for the repository's contributors and for each person's display name,
drops the bots, and writes docs/data/contributors.json in one fixed form. The README
block is then rendered from that file by scripts/_contributors_block.py
(tests/unit/test_contributors_block.py). The script runs in the contributors workflow, with
the workflow's token; no test here reaches a network.

What could go wrong, and is therefore asserted
----------------------------------------------
A listing that is missing a page looks exactly like a repository with fewer people, and
writing it would remove real contributors from the README with nothing red. So the script
reads the count a second way, with a request of another shape, and refuses a listing that
does not match it. The planted control drops a page from the listing: the refresh must
refuse in plain words and leave the file as it was, and the same data with every page must
be accepted, so the refusal is the page and not the planted data.

Then the rest of what a refresh promises: bots are dropped by the type GitHub reports and
by the ``[bot]`` ending of the login, and are never asked for a name; a name that cannot
be read refuses the whole run, so there are no half-filled names; the bytes are the same
for the same people in any order; the file is in the form the repository's JSON formatter
hook leaves alone; and a run that changes nothing writes nothing.

Constraints
-----------
Every ``gh`` call goes through a runner a test hands in. The one test of the real runner
patches ``subprocess.run``, and a guard fails any other test that starts a process. The
expected file is written out by hand, never produced by the script under test.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
SCRIPT = SCRIPTS / "refresh_contributors.py"

REPOSITORY = "awslabs/automated-security-helper"
DATA = Path("docs") / "data" / "contributors.json"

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


def refresher():
    return _load("ash_refresh_contributors_under_test", SCRIPT)


@pytest.fixture(autouse=True)
def no_process_is_started(monkeypatch):
    """No test here starts a process, so none can reach a network by that road."""

    def refuse(*args, **kwargs):
        raise AssertionError(f"a test started a process: {args!r}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


# ---------------------------------------------------------------------------
# A gh that answers from planted rows, and records every call
# ---------------------------------------------------------------------------


def person(login: str, github_id: int, contributions: int, **extra) -> dict:
    """One row as the contributors endpoint gives it."""
    return {
        "login": login,
        "id": github_id,
        "node_id": f"U_{github_id}",
        "avatar_url": f"https://avatars.githubusercontent.com/u/{github_id}?v=4",
        "html_url": f"https://github.com/{login}",
        "type": "User",
        "site_admin": False,
        "contributions": contributions,
        **extra,
    }


def bot(login: str, github_id: int, contributions: int) -> dict:
    return person(login, github_id, contributions, type="Bot")


ALICE = person("alice", 1001, 120)
BOB = person("bob-dev", 2002, 45)
CAROL = person("carol", 3003, 45)
DEPENDABOT = bot("dependabot[bot]", 49699333, 900)

NAMES = {"alice": "Alice Example", "bob-dev": None, "carol": "  Carol \n Example "}

EXPECTED = """\
{
  "contributors": [
    {
      "avatar_url": "https://avatars.githubusercontent.com/u/1001?v=4",
      "contributions": 120,
      "id": 1001,
      "login": "alice",
      "name": "Alice Example",
      "profile_url": "https://github.com/alice"
    },
    {
      "avatar_url": "https://avatars.githubusercontent.com/u/2002?v=4",
      "contributions": 45,
      "id": 2002,
      "login": "bob-dev",
      "name": null,
      "profile_url": "https://github.com/bob-dev"
    },
    {
      "avatar_url": "https://avatars.githubusercontent.com/u/3003?v=4",
      "contributions": 45,
      "id": 3003,
      "login": "carol",
      "name": "Carol Example",
      "profile_url": "https://github.com/carol"
    }
  ],
  "repository": "awslabs/automated-security-helper"
}
"""


class FakeGitHub:
    """``gh`` as the script calls it: a listing, a count read and one profile per login.

    ``drop_page`` removes that page (counting from zero) from the paginated listing and
    from nothing else, which is how a read that lost a page looks. ``count`` overrides the
    total the count read reports. ``failing`` names the logins whose profile read fails.
    """

    PAGE = 100

    def __init__(
        self,
        rows: list[dict],
        names: dict[str, str | None] | None = None,
        *,
        drop_page: int | None = None,
        count: int | None = None,
        failing: tuple[str, ...] = (),
    ) -> None:
        self.rows = rows
        self.names = NAMES if names is None else names
        self.drop_page = drop_page
        self.count = count
        self.failing = failing
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, args) -> str:
        args = tuple(args)
        self.calls.append(args)
        listing = f"repos/{REPOSITORY}/contributors?per_page=100"
        counting = f"repos/{REPOSITORY}/contributors?per_page=1"
        if args == ("api", "--paginate", listing):
            pages = [
                self.rows[start : start + self.PAGE]
                for start in range(0, len(self.rows), self.PAGE)
            ]
            if self.drop_page is not None:
                del pages[self.drop_page]
            return json.dumps([row for page in pages for row in page])
        if args == ("api", "-i", counting):
            total = len(self.rows) if self.count is None else self.count
            link = ""
            if total > 1:
                link = (
                    "Link: <https://api.github.com/repositories/1/contributors"
                    '?per_page=1&page=2>; rel="next", '
                    "<https://api.github.com/repositories/1/contributors"
                    f'?per_page=1&page={total}>; rel="last"\r\n'
                )
            head = f"HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n{link}\r\n"
            return head + json.dumps(self.rows[:1])
        if len(args) == 2 and args[0] == "api" and args[1].startswith("users/"):
            login = args[1].removeprefix("users/")
            if login in self.failing:
                raise refresher().RefreshError(f"gh api users/{login} failed (exit 1)")
            return json.dumps({"login": login, "name": self.names.get(login)})
        raise AssertionError(f"an unplanned gh call: {args!r}")

    def profile_reads(self) -> list[str]:
        return [call[1] for call in self.calls if call[1].startswith("users/")]


def many(count: int) -> list[dict]:
    return [person(f"user{n:03d}", 7000 + n, 1000 - n) for n in range(count)]


def read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


# ---------------------------------------------------------------------------
# A complete read
# ---------------------------------------------------------------------------


def test_a_complete_read_writes_the_data_file_in_the_form_the_design_gives(tmp_path):
    gh = FakeGitHub([ALICE, BOB, CAROL, DEPENDABOT])

    changed = refresher().refresh(tmp_path, gh, REPOSITORY)

    assert changed is True
    assert read(tmp_path / DATA) == EXPECTED


def test_the_file_is_in_the_form_the_formatter_hook_leaves_alone(tmp_path):
    accented = f"Jos{chr(0xE9)} {chr(0x1F600)}"
    gh = FakeGitHub([ALICE], {"alice": accented})
    refresher().refresh(tmp_path, gh, REPOSITORY)

    text = read(tmp_path / DATA)

    assert "\r" not in text
    assert text.endswith("}\n") and not text.endswith("\n\n")
    assert text.isascii(), "a name outside ASCII must be written as a JSON escape"
    planted = json.loads(text)
    assert planted["contributors"][0]["name"] == accented
    assert text == json.dumps(planted, indent=2, sort_keys=True) + "\n"


def test_people_are_ordered_by_contributions_and_then_by_login(tmp_path):
    rows = [person("zed", 1, 5), person("Amy", 2, 5), person("bob", 3, 9)]
    gh = FakeGitHub(rows, {})

    refresher().refresh(tmp_path, gh, REPOSITORY)

    logins = [p["login"] for p in json.loads(read(tmp_path / DATA))["contributors"]]
    assert logins == ["bob", "Amy", "zed"]


def test_the_same_people_in_any_order_give_the_same_bytes(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    rows = [ALICE, BOB, CAROL, DEPENDABOT]

    refresher().refresh(first, FakeGitHub(rows), REPOSITORY)
    refresher().refresh(second, FakeGitHub(list(reversed(rows))), REPOSITORY)

    assert (first / DATA).read_bytes() == (second / DATA).read_bytes()


def test_a_run_that_changes_nothing_writes_nothing(tmp_path):
    refresher().refresh(tmp_path, FakeGitHub([ALICE, BOB, CAROL]), REPOSITORY)
    target = tmp_path / DATA
    before = (target.read_bytes(), target.stat().st_mtime_ns)

    changed = refresher().refresh(tmp_path, FakeGitHub([ALICE, BOB, CAROL]), REPOSITORY)

    assert changed is False
    assert (target.read_bytes(), target.stat().st_mtime_ns) == before


def test_a_new_contributor_changes_the_file(tmp_path):
    refresher().refresh(tmp_path, FakeGitHub([ALICE]), REPOSITORY)
    before = read(tmp_path / DATA)

    changed = refresher().refresh(tmp_path, FakeGitHub([ALICE, BOB]), REPOSITORY)

    assert changed is True
    assert read(tmp_path / DATA) != before
    assert '"bob-dev"' in read(tmp_path / DATA)


def test_the_file_carries_no_clock_and_no_run_identity(tmp_path):
    refresher().refresh(tmp_path, FakeGitHub([ALICE, BOB]), REPOSITORY)

    planted = json.loads(read(tmp_path / DATA))

    assert set(planted) == {"contributors", "repository"}
    for person_ in planted["contributors"]:
        assert set(person_) == {
            "login",
            "id",
            "name",
            "avatar_url",
            "profile_url",
            "contributions",
        }


# ---------------------------------------------------------------------------
# Bots
# ---------------------------------------------------------------------------


def test_bots_are_dropped_by_type_and_by_the_ending_of_the_login(tmp_path):
    rows = [
        ALICE,
        DEPENDABOT,
        bot("Copilot", 198982749, 12),
        person("renovate[bot]", 29139614, 30),
        {
            "type": "Anonymous",
            "email": "x@example.com",
            "name": "Anon",
            "contributions": 2,
        },
    ]
    gh = FakeGitHub(rows, {"alice": "Alice Example"})

    refresher().refresh(tmp_path, gh, REPOSITORY)

    planted = json.loads(read(tmp_path / DATA))
    assert [p["login"] for p in planted["contributors"]] == ["alice"]
    text = read(tmp_path / DATA)
    for word in ("[bot]", "Copilot", "dependabot", "renovate", "Anon"):
        assert word not in text, word


def test_a_bot_is_never_asked_for_a_name(tmp_path):
    rows = [ALICE, DEPENDABOT, bot("Copilot", 198982749, 12)]
    gh = FakeGitHub(rows, {"alice": "Alice Example"})

    refresher().refresh(tmp_path, gh, REPOSITORY)

    assert gh.profile_reads() == ["users/alice"]


def test_the_count_read_counts_the_bots_the_listing_holds(tmp_path):
    """Both reads see the raw list, so a bot is no reason for them to disagree."""
    gh = FakeGitHub([ALICE, DEPENDABOT, bot("Copilot", 198982749, 12)], {})

    assert refresher().count_rows(gh, REPOSITORY) == 3
    assert len(refresher().read_rows(gh, REPOSITORY)) == 3


# ---------------------------------------------------------------------------
# The pagination assertion, and its planted control
# ---------------------------------------------------------------------------


def test_a_listing_that_lost_a_page_is_refused_and_nothing_is_written(tmp_path):
    gh = FakeGitHub(many(150), {}, drop_page=1)

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().refresh(tmp_path, gh, REPOSITORY)

    message = str(caught.value)
    assert "100" in message and "150" in message, message
    assert "partial" in message
    assert "nothing was written" in message
    assert not (tmp_path / DATA).exists()
    assert gh.profile_reads() == [], "names were read for a listing that was refused"


def test_a_listing_that_lost_a_page_leaves_an_existing_file_as_it_was(tmp_path):
    refresher().refresh(tmp_path, FakeGitHub(many(150), {}), REPOSITORY)
    before = (tmp_path / DATA).read_bytes()

    with pytest.raises(refresher().RefreshError):
        refresher().refresh(
            tmp_path, FakeGitHub(many(150), {}, drop_page=0), REPOSITORY
        )

    assert (tmp_path / DATA).read_bytes() == before


def test_the_same_data_with_every_page_is_accepted(tmp_path):
    """Control for the two tests above: the refusal is the missing page, not the data."""
    gh = FakeGitHub(many(150), {})

    assert refresher().refresh(tmp_path, gh, REPOSITORY) is True

    assert len(json.loads(read(tmp_path / DATA))["contributors"]) == 150


def test_a_listing_longer_than_the_count_is_refused_too(tmp_path):
    gh = FakeGitHub(many(5), {}, count=4)

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().refresh(tmp_path, gh, REPOSITORY)

    assert "5" in str(caught.value) and "4" in str(caught.value)
    assert not (tmp_path / DATA).exists()


def test_the_count_is_read_with_a_request_of_another_shape_than_the_listing(tmp_path):
    gh = FakeGitHub([ALICE, BOB, CAROL])

    refresher().refresh(tmp_path, gh, REPOSITORY)

    listing = [c for c in gh.calls if c[:2] == ("api", "--paginate")]
    counting = [c for c in gh.calls if c[:2] == ("api", "-i")]
    assert len(listing) == 1 and len(counting) == 1
    assert "per_page=100" in listing[0][2]
    assert "per_page=1" in counting[0][2] and "per_page=100" not in counting[0][2]


def test_a_single_contributor_has_no_link_header_and_is_counted_from_the_body():
    gh = FakeGitHub([ALICE])

    assert refresher().count_rows(gh, REPOSITORY) == 1


def test_an_empty_repository_is_refused_and_nothing_is_written(tmp_path):
    gh = FakeGitHub([])

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().refresh(tmp_path, gh, REPOSITORY)

    assert "no contributors" in str(caught.value)
    assert not (tmp_path / DATA).exists()


def test_a_count_read_that_does_not_read_is_refused():
    def odd(args):
        return "not a response at all"

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().count_rows(odd, REPOSITORY)

    assert "count" in str(caught.value)


# ---------------------------------------------------------------------------
# Refusals: a plain message, and nothing written
# ---------------------------------------------------------------------------


def test_a_name_that_cannot_be_read_refuses_the_whole_run(tmp_path):
    refresher().refresh(tmp_path, FakeGitHub([ALICE, BOB]), REPOSITORY)
    before = (tmp_path / DATA).read_bytes()
    gh = FakeGitHub([ALICE, BOB, CAROL], failing=("bob-dev",))

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().refresh(tmp_path, gh, REPOSITORY)

    assert "bob-dev" in str(caught.value)
    assert (tmp_path / DATA).read_bytes() == before


@pytest.mark.parametrize(
    ("row", "said"),
    [
        pytest.param({**ALICE, "login": None}, "login", id="no-login"),
        pytest.param({**ALICE, "login": "a b"}, "login", id="a-login-with-a-space"),
        pytest.param({**ALICE, "id": "1001"}, "id", id="an-id-as-text"),
        pytest.param({**ALICE, "id": True}, "id", id="an-id-that-is-true"),
        pytest.param({**ALICE, "contributions": 0}, "contributions", id="none-made"),
    ],
)
def test_a_row_the_script_cannot_trust_is_refused_naming_it(tmp_path, row, said):
    gh = FakeGitHub([row, BOB], {})

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().refresh(tmp_path, gh, REPOSITORY)

    assert said in str(caught.value)
    assert not (tmp_path / DATA).exists()


def test_a_listing_that_is_not_a_list_is_refused():
    def odd(args):
        return json.dumps({"message": "Not Found"})

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().read_rows(odd, REPOSITORY)

    assert "list" in str(caught.value)


def test_a_repository_name_that_is_not_one_is_refused(tmp_path, capsys):
    gh = FakeGitHub([ALICE])

    code = refresher().main(["--repo", "a/b; rm -rf /"], root=tmp_path, runner=gh)

    assert code == 2
    assert capsys.readouterr().err.startswith("refused:")
    assert gh.calls == []


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------


def test_the_command_line_writes_and_then_reports_nothing_to_do(tmp_path, capsys):
    gh = FakeGitHub([ALICE, BOB, CAROL, DEPENDABOT])

    assert refresher().main([], root=tmp_path, runner=gh) == 0
    first = capsys.readouterr().out
    assert first.startswith("refreshed: docs/data/contributors.json")
    assert "3 contributors" in first
    assert read(tmp_path / DATA) == EXPECTED

    assert (
        refresher().main([], root=tmp_path, runner=FakeGitHub([ALICE, BOB, CAROL])) == 0
    )
    assert capsys.readouterr().out.startswith("current: docs/data/contributors.json")


def test_the_command_line_refuses_a_partial_read_with_exit_two(tmp_path, capsys):
    gh = FakeGitHub(many(150), {}, drop_page=1)

    assert refresher().main([], root=tmp_path, runner=gh) == 2

    err = capsys.readouterr().err
    assert err.startswith("refused:"), err
    assert "Traceback" not in err
    assert not (tmp_path / DATA).exists()


# ---------------------------------------------------------------------------
# The real runner
# ---------------------------------------------------------------------------


def test_the_runner_hands_gh_an_argument_list_and_returns_what_it_printed(monkeypatch):
    seen: dict = {}

    def fake_run(command, **kwargs):
        seen["command"] = command
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, stdout='[{"a": 1}]', stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    out = refresher().make_runner("gh")(["api", "rate_limit"])

    assert out == '[{"a": 1}]'
    assert seen["command"] == ["gh", "api", "rate_limit"]
    assert not seen["kwargs"].get("shell")
    assert seen["kwargs"].get("timeout")


def test_a_gh_that_fails_is_reported_with_its_own_words(monkeypatch):
    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(
            command, 1, stdout="", stderr="HTTP 403: API rate limit exceeded"
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().make_runner("gh")(["api", "rate_limit"])

    message = str(caught.value)
    assert "exit 1" in message and "API rate limit exceeded" in message


def test_a_missing_gh_is_reported_in_plain_words(monkeypatch):
    def fake_run(command, **kwargs):
        raise FileNotFoundError(command[0])

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().make_runner("gh")(["api", "rate_limit"])

    assert "GitHub CLI" in str(caught.value)
    assert "not found" in str(caught.value)


def test_a_gh_that_hangs_is_reported_and_not_waited_for_forever(monkeypatch):
    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(refresher().RefreshError) as caught:
        refresher().make_runner("gh")(["api", "rate_limit"])

    assert "did not answer" in str(caught.value)


# ---------------------------------------------------------------------------
# The script's own promises
# ---------------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
    return found


def test_the_script_needs_only_the_standard_library_and_the_renderer():
    imported = _imports(SCRIPT)

    outside = sorted(
        imported
        - set(sys.stdlib_module_names)
        - {"__future__", "_contributors_block", "_generated_blocks"}
    )
    assert imported, "parsed the wrong script"
    assert not outside, f"{SCRIPT.name} imports {outside}"


def test_the_script_reaches_github_only_through_the_cli():
    imported = _imports(SCRIPT)
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    shell_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.keyword)
        and node.arg == "shell"
        and isinstance(node.value, ast.Constant)
        and node.value.value
    ]

    assert not imported & {"urllib", "http", "socket", "ssl", "requests", "ftplib"}
    assert not shell_calls, "gh is started without a shell"


def test_the_script_reads_a_token_from_nowhere_itself():
    """The CLI finds its own token; the script neither reads nor prints a credential."""
    source = SCRIPT.read_text(encoding="utf-8")

    for word in ("GITHUB_TOKEN", "GH_TOKEN", "Authorization", "os.environ"):
        assert word not in source, word
