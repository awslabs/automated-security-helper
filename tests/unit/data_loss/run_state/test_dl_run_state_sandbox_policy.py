"""The sandbox policy document: every refusal exits 126 and says which part.

The policy is parsed before any fork, restriction or exec, so each refusal can be
checked in process. A refusal stays a refusal (exit 126, a line on stderr); an
empty grant list is accepted, since it can only narrow access.
"""

import sys

import pytest

if sys.platform != "linux":
    pytest.skip("the wrapper uses prctl and /proc, Linux only", allow_module_level=True)

from automated_security_helper.utils.sandbox import landlock_exec  # noqa: E402
from tests.unit.data_loss.dl_kit.dl_mutations import (  # noqa: E402
    cut_inside,
    json_escape_of,
    json_text,
    LONE_SURROGATE,
)

pytestmark = pytest.mark.unit

READ_ONLY = ["/usr", "/etc", "/opt"]


def _document(**changes):
    document = {"read_only": list(READ_ONLY), "writable": ["/work"], "network": False}
    document.update(changes)
    return document


def _refused(capsys, text):
    with pytest.raises(SystemExit) as raised:
        landlock_exec._parse_policy(text)
    assert raised.value.code == 126
    return capsys.readouterr().err


def test_the_control_policy_is_accepted():
    assert landlock_exec._parse_policy(json_text(_document())) == _document()


def test_an_empty_grant_list_is_accepted():
    assert landlock_exec._parse_policy(json_text(_document(read_only=[]))) == (
        _document(read_only=[])
    )


def test_a_network_that_is_not_a_bool_is_refused(capsys):
    err = _refused(capsys, json_text(_document(network=1)))
    assert err.startswith("ash-landlock: ")
    assert "'network' must be a bool" in err


def test_a_missing_required_key_is_refused(capsys):
    document = _document()
    del document["writable"]
    err = _refused(capsys, json_text(document))
    assert err.startswith("ash-landlock: ")
    assert "lacks the key 'writable'" in err


def test_a_relative_grant_is_refused(capsys):
    err = _refused(capsys, json_text(_document(read_only=["/usr", "relative/dir"])))
    assert err.startswith("ash-landlock: ")
    assert "'read_only' must name absolute paths" in err


def test_a_grant_the_filesystem_cannot_hold_is_refused(capsys):
    text = json_text(_document(read_only=["/usr", "/etc", "/opt"])).replace(
        '"/etc"', '"/etc' + json_escape_of(LONE_SURROGATE) + '"'
    )
    err = _refused(capsys, text)
    assert err.startswith("ash-landlock: ")
    assert "paths the filesystem can hold" in err


def test_a_grant_with_a_nul_byte_is_refused_naming_the_key(capsys):
    err = _refused(
        capsys, json_text(_document(read_only=["/usr", "/etc" + chr(0) + "x"]))
    )
    assert err.startswith("ash-landlock: ")
    assert "'read_only'" in err
    assert "without a NUL byte" in err


def test_a_document_cut_short_is_refused(capsys):
    err = _refused(capsys, cut_inside(json_text(_document()), "/etc"))
    assert err.startswith("ash-landlock: ")
    assert "not valid JSON" in err


def test_an_unknown_key_is_refused(capsys):
    err = _refused(capsys, json_text(_document(x=1)))
    assert err.startswith("ash-landlock: ")
    assert "unknown key 'x'" in err
