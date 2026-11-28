"""git's output is read as the bytes it wrote, and a delivery's paths as git wrote them.

git for Windows writes UTF-8 whatever the console's code page is. A delivery that
read git's pipes in the default text encoding, which on Windows is that code page,
turned a letter outside ASCII into two others, so two spellings of one name were
never grouped and the names a client was told were wrong. On any platform it also
read a carriage return in a path as a newline and a byte that is not valid UTF-8 as
the text of its escape, so the path was looked up under a name the volume does not
hold, and a path that was there read as missing.

Each case runs a stand-in git as a process, started by this interpreter, that writes
the bytes it is given. Nothing is cloned and nothing reaches the network.
"""

from __future__ import annotations

import codecs
import locale
import os
import subprocess
import sys
import types
from pathlib import Path
from typing import Any, Dict, Iterator, List, Sequence, Tuple

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from automated_security_helper.cli.mcp.sessions import reset_default_registry_for_tests
from automated_security_helper.cli.mcp_tools import mcp_set_source_git
from tests.unit.data_loss.mcp_deliveries.dl_express_delivery_doubles import (
    git_collision_stderr,
    read_tree,
)

pytestmark = pytest.mark.integration

HOST = "git.dl-bytes.invalid"
URL = f"https://{HOST}/team/repo.git"
SESSION = "dl-git-bytes-session"

# A capital and a small letter U with a diaeresis, written with chr() so that no
# line of this file holds a letter outside ASCII. Two spellings of a name that
# differ only in this letter are one group on a volume that folds case.
CAPITAL_U = chr(0xDC)
SMALL_U = chr(0xFC)
UPPER_PATH = "docs/" + CAPITAL_U + "ber.md"
LOWER_PATH = "docs/" + SMALL_U + "ber.md"


def _is_utf8(encoding: str) -> bool:
    return codecs.lookup(encoding).name == "utf-8"


# The desks and CI read text as UTF-8. Where this process does not, the cases that
# compare with a UTF-8 reading cannot say what they are meant to.
FILE_SYSTEM_IS_UTF8 = _is_utf8(sys.getfilesystemencoding())
READS_UTF8 = _is_utf8(locale.getpreferredencoding(False)) and FILE_SYSTEM_IS_UTF8
NOT_UTF8_REASON = (
    "this process does not read text as UTF-8, so the reading the case compares "
    "with is not the one it makes"
)

# The stand-in is one fixed script. What the clone writes (path bytes and content
# bytes), what the clone says on stderr and what a listing of the paths writes are
# Python literals in a file beside it, which the script parses and never runs. Its
# step is the first of the words in STEPS that its argv holds.
_STAND_IN_GIT = """\
import ast
import os
import sys

LITERALS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "stand-in-git-literals.txt"
)
with open(LITERALS, encoding="utf-8") as given:
    FILES, CLONE_STDERR, LISTING = ast.literal_eval(given.read())
STEPS = ("clone", "rev-parse", "fetch", "checkout", "ls-files")
argv = sys.argv[1:]
step = next((arg for arg in argv if arg in STEPS), None)
if step == "clone":
    target = os.fsencode(argv[-1])
    for relative, data in FILES:
        path = os.path.join(target, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
    sys.stderr.buffer.write(CLONE_STDERR)
if step == "ls-files":
    sys.stdout.buffer.write(LISTING)
sys.stdout.flush()
sys.stderr.flush()
"""


def listing_of(*names: str) -> bytes:
    """What ``git ls-files -z`` writes for these names: each one UTF-8, NUL-ended."""
    return b"".join(name.encode("utf-8") + b"\0" for name in names)


@pytest.fixture(autouse=True)
def delivery_environment(tmp_path, monkeypatch) -> Iterator[Path]:
    """The workspace and the allowed host the delivery reads from the environment,
    and no record of a delivered tree from another case."""
    workspace = tmp_path / "workspaces"
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(workspace))
    monkeypatch.setenv(sd.ASH_MCP_GIT_ALLOWED_HOSTS_ENV, HOST)
    monkeypatch.delenv("ASH_MCP_TRANSPORT", raising=False)
    monkeypatch.setattr(sd, "_SESSION_SOURCE_DIRS", {})
    reset_default_registry_for_tests()
    yield workspace
    reset_default_registry_for_tests()


@pytest.fixture
def stand_in_git(tmp_path, monkeypatch):
    """Names the stand-in git as the delivery's git, once it is told what to write."""
    script = tmp_path / "stand-in-git.py"
    literals = tmp_path / "stand-in-git-literals.txt"

    def install(
        *,
        files: Sequence[Tuple[bytes, bytes]] = (),
        clone_stderr: bytes = b"",
        listing: bytes = b"",
    ) -> None:
        literals.write_text(
            repr((list(files), clone_stderr, listing)), encoding="utf-8"
        )
        script.write_text(_STAND_IN_GIT, encoding="utf-8")
        monkeypatch.setattr(sd, "_GIT_ARGV", (sys.executable, str(script)))

    return install


@pytest.fixture
def ansi_default_text(monkeypatch):
    """A Popen that reads a text-mode pipe in code page 1252 unless told otherwise.

    That is what Popen does on Windows outside UTF-8 mode, where the default text
    encoding is the ANSI code page. Only source_delivery sees it.
    """
    real_popen = subprocess.Popen

    def popen(*args: Any, **kwargs: Any):
        asks_for_text = (
            kwargs.get("text")
            or kwargs.get("universal_newlines")
            or kwargs.get("errors") is not None
        )
        if asks_for_text and kwargs.get("encoding") is None:
            kwargs["encoding"] = "cp1252"
        return real_popen(*args, **kwargs)

    names: Dict[str, Any] = {
        name: getattr(subprocess, name)
        for name in dir(subprocess)
        if not name.startswith("_")
    }
    names["Popen"] = popen
    monkeypatch.setattr(sd, "subprocess", types.SimpleNamespace(**names))


@pytest.mark.skipif(not READS_UTF8, reason=NOT_UTF8_REASON)
def test_a_ref_delivery_groups_two_spellings_that_differ_in_a_letter_outside_ascii(
    stand_in_git, ansi_default_text
):
    stand_in_git(
        files=[
            (b"README.md", b"# demo\n"),
            (LOWER_PATH.encode("utf-8"), b"second\n"),
        ],
        listing=listing_of("README.md", UPPER_PATH, LOWER_PATH),
    )

    answer = mcp_set_source_git(url=URL, ref="main", session_id=SESSION)

    assert answer.get("success") is True, answer
    assert answer.get("collided_paths") == [UPPER_PATH, LOWER_PATH]
    assert read_tree(Path(answer["source_dir"])) == {
        "README.md": b"# demo\n",
        LOWER_PATH: b"second\n",
    }


@pytest.mark.skipif(not READS_UTF8, reason=NOT_UTF8_REASON)
def test_a_clone_report_names_a_path_with_a_letter_outside_ascii_as_git_wrote_it(
    stand_in_git, ansi_default_text
):
    stand_in_git(
        files=[
            (b"README.md", b"# demo\n"),
            (LOWER_PATH.encode("utf-8"), b"second\n"),
        ],
        clone_stderr=git_collision_stderr([UPPER_PATH, LOWER_PATH]).encode("utf-8"),
    )

    answer = mcp_set_source_git(url=URL, session_id=SESSION)

    assert answer.get("success") is True, answer
    assert answer.get("collided_paths") == [UPPER_PATH, LOWER_PATH]


@pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows name cannot hold a carriage return"
)
def test_a_path_holding_a_carriage_return_is_looked_up_as_git_wrote_it(stand_in_git):
    stand_in_git(
        files=[(b"docs/note\r.md", b"second\n")],
        listing=b"docs/Note\r.md\0docs/note\r.md\0",
    )
    collided: List[str] = []

    sd.set_source_git(url=URL, ref="main", session_id=SESSION, collided_paths=collided)

    assert collided == ["docs/Note\r.md", "docs/note\r.md"]


@pytest.mark.skipif(
    sys.platform == "win32", reason="a Windows name is not made of arbitrary bytes"
)
@pytest.mark.skipif(
    not FILE_SYSTEM_IS_UTF8, reason="the file system's encoding is not UTF-8"
)
def test_a_path_git_wrote_in_bytes_that_are_not_utf8_is_looked_up_as_git_wrote_it(
    stand_in_git, tmp_path
):
    try:
        with open(os.path.join(os.fsencode(tmp_path), b"probe\xff"), "wb"):
            pass
    except OSError:
        pytest.skip("this volume refuses a name that is not valid UTF-8")
    stand_in_git(
        files=[(b"docs/n\xffte.md", b"second\n")],
        listing=b"docs/N\xffte.md\0docs/n\xffte.md\0",
    )
    collided: List[str] = []

    sd.set_source_git(url=URL, ref="main", session_id=SESSION, collided_paths=collided)

    assert collided == [
        os.fsdecode(b"docs/N\xffte.md"),
        os.fsdecode(b"docs/n\xffte.md"),
    ]


@pytest.mark.skipif(not READS_UTF8, reason=NOT_UTF8_REASON)
def test_git_output_is_decoded_the_same_whatever_the_default_text_encoding(
    ansi_default_text,
):
    # Both pipes get the UTF-8 bytes of a capital U with a diaeresis, then "ber", a
    # carriage return and a newline.
    code = (
        "import sys; "
        "data = bytes([0xC3, 0x9C]) + b'ber' + bytes([13, 10]); "
        "sys.stdout.buffer.write(data); "
        "sys.stderr.buffer.write(data)"
    )

    result = sd._run_git([sys.executable, "-c", code], env=dict(os.environ))

    assert result.stdout == CAPITAL_U + "ber\n"
    assert result.stderr == CAPITAL_U + "ber\n"
