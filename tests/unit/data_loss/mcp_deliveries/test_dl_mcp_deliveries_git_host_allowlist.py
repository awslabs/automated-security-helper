"""The operator's list of git hosts: an entry that cannot be read allows
nothing and is named by position, and the entries around it are kept. An unset
list allows no remote.
"""

import sys

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

ENV = sd.ASH_MCP_GIT_ALLOWED_HOSTS_ENV


def test_three_readable_entries_are_all_read(monkeypatch, capture):
    monkeypatch.setenv(ENV, "github.com gitlab.example.com:2222 ssh://git.example.org")
    assert sd._git_allowed_entries() == [
        (None, "github.com", None),
        (None, "gitlab.example.com", 2222),
        ("ssh", "git.example.org", None),
    ]
    assert_no_ash_warning(capture)


def test_an_entry_with_another_scheme_is_dropped_and_named_by_position(
    monkeypatch, capture
):
    monkeypatch.setenv(
        ENV, f"github.com ftp://{CANARY}.example gitlab.example.com:2222"
    )
    assert sd._git_allowed_entries() == [
        (None, "github.com", None),
        (None, "gitlab.example.com", 2222),
    ]
    assert_ash_warning_naming(capture, ENV, "entry 2 cannot be read and allows nothing")
    assert_not_echoed(ash_messages(capture))


def test_a_port_out_of_range_is_dropped_and_named(monkeypatch, capture):
    monkeypatch.setenv(ENV, "github.com,gitlab.example.com:99999,ssh://git.example.org")
    assert sd.git_allowed_hosts() == frozenset({"github.com", "git.example.org"})
    assert_ash_warning_naming(capture, ENV, "entry 2 cannot be read and allows nothing")


def test_port_zero_is_dropped_and_named(monkeypatch, capture):
    monkeypatch.setenv(ENV, "a.example b.example:0 c.example")
    assert sd.git_allowed_hosts() == frozenset({"a.example", "c.example"})
    assert_ash_warning_naming(capture, ENV, "entry 2 cannot be read")


@pytest.mark.skipif(
    sys.platform == "win32", reason="Windows environment blocks are UTF-16"
)
def test_a_host_with_undecodable_bytes_is_dropped_and_named(monkeypatch, capture):
    monkeypatch.setenv(ENV, "a.example b" + chr(0xDCFF) + ".example c.example")
    assert sd.git_allowed_hosts() == frozenset({"a.example", "c.example"})
    assert_ash_warning_naming(capture, ENV, "entry 2 cannot be read")


def test_an_empty_port_is_dropped_and_named(monkeypatch, capture):
    monkeypatch.setenv(ENV, "a.example gitlab.example.com: c.example")
    assert sd.git_allowed_hosts() == frozenset({"a.example", "c.example"})
    assert_ash_warning_naming(capture, ENV, "entry 2 cannot be read")


def test_a_path_in_place_of_a_host_is_dropped_and_named(monkeypatch, capture):
    monkeypatch.setenv(ENV, "a.example /srv/repo c.example")
    assert sd.git_allowed_hosts() == frozenset({"a.example", "c.example"})
    assert_ash_warning_naming(capture, ENV, "entry 2 cannot be read")


def test_a_stray_comma_leaves_no_entry_and_no_warning(monkeypatch, capture):
    monkeypatch.setenv(ENV, "a.example,,b.example")
    assert sd.git_allowed_hosts() == frozenset({"a.example", "b.example"})
    assert_no_ash_warning(capture)


def test_the_same_host_twice_is_kept_once(monkeypatch, capture):
    monkeypatch.setenv(ENV, "a.example a.example")
    assert sd.git_allowed_hosts() == frozenset({"a.example"})
    assert_no_ash_warning(capture)


def test_an_unset_list_allows_no_remote(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)
    assert sd.git_allowed_hosts() == frozenset()
    assert not sd.clone_endpoint_allowed("https", "github.com", 443)
