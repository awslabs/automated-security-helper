"""A sandbox grant entry that cannot be resolved is named by its position.

An entry that cannot be resolved grants nothing and is left out, which is the
safe side. The operator must be able to tell which of several entries grants
nothing, so the warning names the entry's place in the variable and never the
entry itself. A link that leads back to itself is such an entry on every
supported Python, and a relative entry, which grants the server's working
directory or a directory under it, is named too.
"""

import os
import sys
from pathlib import Path

import pytest

from automated_security_helper.config import mcp_sandbox
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
    ash_warnings,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import symlink_where_allowed

pytestmark = pytest.mark.unit

#: The class of the error a link loop is left out with. ``Path.resolve`` raised
#: RuntimeError for one up to Python 3.12; from 3.13 the strict resolve the grant
#: reader tries first raises OSError.
LOOP_ERROR = "RuntimeError" if sys.version_info < (3, 13) else "OSError"


@pytest.fixture
def grants(tmp_path, monkeypatch):
    """Three directories; the middle entry of ``raw`` is the one that fails."""
    monkeypatch.setattr(mcp_sandbox, "_WARNED_UNRESOLVED_GRANTS", set())
    first = tmp_path / "granted-a"
    middle = tmp_path / "granted-middle"
    last = tmp_path / "granted-b"
    for directory in (first, middle, last):
        directory.mkdir()
    refused = tmp_path / CANARY / "refused"
    return {
        "first": first,
        "middle": middle,
        "last": last,
        "raw_control": os.pathsep.join([str(first), str(middle), str(last)]),
        "raw": os.pathsep.join([str(first), str(refused), str(last)]),
    }


def raw_with(grants, middle):
    """The grant with *middle* between its two good entries."""
    return os.pathsep.join([str(grants["first"]), str(middle), str(grants["last"])])


def a_link_loop(directory: Path) -> Path:
    """Two links that point at each other, made under *directory*; the first is
    returned. CANARY is a directory of the path, so a message that repeated the
    entry would show it."""
    parent = directory / CANARY
    parent.mkdir(parents=True)
    first = parent / "round"
    second = parent / "and-round"
    symlink_where_allowed(first, second)
    symlink_where_allowed(second, first)
    return first


def make_resolve_refuse(monkeypatch, error):
    """``Path.resolve`` raises *error* for a path named ``refused``: a file system
    that refuses the lookup, which a test cannot make a real one do portably."""
    real = Path.resolve

    def resolve(self, *args, **kwargs):
        if self.name == "refused":
            raise error(f"cannot resolve {self}")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)


def make_expanduser_fail(monkeypatch):
    real = Path.expanduser

    def expanduser(self):
        if str(self).startswith("~" + CANARY):
            raise RuntimeError("no home directory")
        return real(self)

    monkeypatch.setattr(Path, "expanduser", expanduser)


def test_the_control_resolves_every_entry(grants, capture):
    roots = mcp_sandbox._parse_roots(grants["raw_control"])
    assert roots == (
        grants["first"].resolve(),
        grants["middle"].resolve(),
        grants["last"].resolve(),
    )
    assert_no_ash_warning(capture)


def test_an_empty_piece_names_nothing_and_never_grants_the_working_directory(
    grants, tmp_path, monkeypatch, capture
):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    raw = os.pathsep.join([str(grants["first"]), "", str(grants["last"])])
    roots = mcp_sandbox._parse_roots(raw)
    assert roots == (grants["first"].resolve(), grants["last"].resolve())
    assert Path.cwd().resolve() not in roots
    assert_no_ash_warning(capture)


def test_a_link_loop_is_left_out_and_named(grants, tmp_path, capture):
    roots = mcp_sandbox._parse_roots(raw_with(grants, a_link_loop(tmp_path)))
    control = (
        grants["first"].resolve(),
        grants["middle"].resolve(),
        grants["last"].resolve(),
    )
    assert_siblings_survive(control, roots, bad_index=1)
    assert_ash_warning_naming(
        capture,
        "MCP sandbox: grant entry 2 of 3 could not be resolved and grants nothing",
        f"({LOOP_ERROR})",
    )
    assert_not_echoed(ash_messages(capture))
    assert not any(
        "ASH_MCP_ALLOWED_ROOTS" in text for text in captured_messages(capture)
    )


def test_a_very_long_entry_is_granted_as_spelled(grants, tmp_path, capture):
    """A file system answers a name this long with an error that is no link loop,
    so the entry is kept as a path that names no directory, and nothing is said.

    Windows is not measured here: there the entry may instead be left out and
    named by position, so that platform keeps both outcomes.
    """
    long_name = "x" * (1 << 20)
    roots = mcp_sandbox._parse_roots(raw_with(grants, tmp_path / long_name))
    assert grants["first"].resolve() in roots and grants["last"].resolve() in roots
    if sys.platform == "win32":
        if len(roots) == 3:
            assert roots[1] == tmp_path.resolve() / long_name
        else:
            assert_ash_warning_naming(capture, "grant entry 2 of 3", "grants nothing")
    else:
        assert roots == (
            grants["first"].resolve(),
            tmp_path.resolve() / long_name,
            grants["last"].resolve(),
        )
        assert_no_ash_warning(capture)


@pytest.mark.skipif(
    sys.platform != "linux", reason="needs a file system that keeps raw bytes"
)
def test_a_directory_named_with_undecodable_bytes_is_granted(
    tmp_path, monkeypatch, capture
):
    monkeypatch.setattr(mcp_sandbox, "_WARNED_UNRESOLVED_GRANTS", set())
    first = tmp_path / "granted-first"
    first.mkdir()
    odd = tmp_path / ("granted-" + chr(0xDCFF))
    os.mkdir(odd)
    monkeypatch.setenv("ASH_MCP_ALLOWED_ROOTS", os.pathsep.join([str(first), str(odd)]))
    roots = mcp_sandbox.operator_scan_roots()
    assert roots == (first.resolve(), odd.resolve())
    assert_no_ash_warning(capture)


ENTRY_POINTS = {
    "parse": None,
    "scan-grant": "ASH_MCP_ALLOWED_ROOTS",
    "config-grant": "ASH_MCP_ALLOWED_CONFIG_ROOTS",
}


def roots_through(entry_point, raw, monkeypatch):
    if entry_point == "parse":
        return mcp_sandbox._parse_roots(raw)
    monkeypatch.setenv(ENTRY_POINTS[entry_point], raw)
    if entry_point == "scan-grant":
        return mcp_sandbox.operator_scan_roots()
    return mcp_sandbox.operator_config_roots()


@pytest.mark.parametrize("entry_point", list(ENTRY_POINTS))
@pytest.mark.parametrize(
    "failure",
    ["a-link-loop", "a-refused-lookup", "a-home-that-cannot-be-found"],
)
def test_an_entry_that_cannot_be_resolved_is_named_by_position(
    grants, tmp_path, monkeypatch, capture, entry_point, failure
):
    raw = grants["raw"]
    ending = "(PermissionError)"
    if failure == "a-link-loop":
        raw = raw_with(grants, a_link_loop(tmp_path))
        ending = f"({LOOP_ERROR})"
    elif failure == "a-refused-lookup":
        make_resolve_refuse(monkeypatch, PermissionError)
    else:
        make_expanduser_fail(monkeypatch)
        raw = raw_with(grants, "~" + CANARY + "/x")
        ending = "(RuntimeError)"
    roots = roots_through(entry_point, raw, monkeypatch)
    assert roots == (grants["first"].resolve(), grants["last"].resolve())
    records = ash_warnings(capture)
    named = [r for r in records if "grant entry 2 of 3" in r.getMessage()]
    assert len(named) == 1, [r.getMessage() for r in records]
    assert named[0].getMessage().endswith(ending)
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize("entry_point", list(ENTRY_POINTS))
@pytest.mark.parametrize(
    "entry",
    [".", "sub"],
    ids=["the-working-directory", "a-directory-under-it"],
)
def test_a_relative_entry_is_named_and_still_granted(
    grants, tmp_path, monkeypatch, capture, entry_point, entry
):
    working = tmp_path / CANARY / "server"
    working.mkdir(parents=True)
    monkeypatch.chdir(working)
    raw = raw_with(grants, entry)
    roots = roots_through(entry_point, raw, monkeypatch)
    assert roots == (
        grants["first"].resolve(),
        (working / entry).resolve(),
        grants["last"].resolve(),
    )
    records = ash_warnings(capture)
    named = [r for r in records if "grant entry 2 of 3" in r.getMessage()]
    assert len(named) == 1, [r.getMessage() for r in records]
    assert "working directory" in named[0].getMessage()
    assert_not_echoed(ash_messages(capture))
    for text in ash_messages(capture):
        assert raw not in text
    assert not any("ASH_MCP_ALLOWED" in text for text in captured_messages(capture))


def test_every_entry_unresolvable_denies_and_each_is_named(
    tmp_path, monkeypatch, capture
):
    from automated_security_helper.cli.mcp.scan_target import validate_scan_target

    monkeypatch.setattr(mcp_sandbox, "_WARNED_UNRESOLVED_GRANTS", set())
    monkeypatch.setenv("ASH_MCP_TRANSPORT", "stdio")
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))
    first = a_link_loop(tmp_path / "one")
    second = a_link_loop(tmp_path / "two")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv(
        "ASH_MCP_ALLOWED_ROOTS", os.pathsep.join([str(first), str(second)])
    )
    refusal = validate_scan_target(elsewhere)
    assert refusal is not None
    text = str(refusal)
    assert "ASH_MCP_ALLOWED_ROOTS" in text
    assert "none of its entries could be resolved" in text
    assert str(first) not in text and str(second) not in text
    assert_ash_warning_naming(capture, "grant entry 1 of 2")
    assert_ash_warning_naming(capture, "grant entry 2 of 2")
    # The loops sit under a CANARY directory: neither the warnings nor the
    # refusal may repeat any part of the entries.
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed([text])
