"""A lock file the harvest cannot check, read or parse.

One lock file among three cannot be told from a directory, cannot be opened, or
holds a document the TOML parser gives up on. The other two are still read and
harvested, and the one is recorded once as a failed input, at error level, with the
type of the error and its own path and nothing taken from the file or from the
error's text. A request to stop the run is no input's failure and still stops it.

A lock file that an ignore path names is left out before it is checked, so a check
that fails for it is no failed input: the operator told the harvest to skip it.
"""

import errno
import logging
import sys
import tomllib
from pathlib import Path

import pytest

from automated_security_helper.base import converter_plugin
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.utils.sdist_harvest import HARVEST_MANIFEST_NAME
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import (
    ServedSdists,
    cargo_lock_of,
    cargo_sdist,
    expected_manifest,
    harvest_dir,
    harvester,
    lock_entry,
    manifest_of,
    sdist_for,
    sdist_url,
    uv_lock_text,
)

pytestmark = pytest.mark.unit

FIRST = "first/uv.lock"
SECOND = "second/uv.lock"
THIRD = "third/uv.lock"
ALPHA = cargo_sdist("alphapkg", "1.0.0", "A")
BETA = cargo_sdist("betapkg", "2.0.0", "B")
GAMMA = cargo_sdist("gammapkg", "3.0.0", "C")
URL_ALPHA = sdist_url("alphapkg", "1.0.0")
URL_BETA = sdist_url("betapkg", "2.0.0")
URL_GAMMA = sdist_url("gammapkg", "3.0.0")


def _lock_of(name, version, payload):
    """A uv.lock whose one package has a platform wheel and pins *payload*."""
    entry = lock_entry(name, version, sdist=sdist_for(name, version, payload))
    return uv_lock_text([entry])


def _over_nested(depth):
    """A lock file that no TOML parser finishes.

    It holds a key of more than *depth* parts, then arrays nested *depth* deep. A
    parser that limits the parts of a key gives up at the key and one that does not
    gives up at the arrays, so each parser gives up on one of the two lines. The
    canary is a comment on the first line, so every parser has read it before it
    gives up: a record that echoed the error's text or quoted the head of the file
    would show it.
    """
    key = ".".join(["part"] * (depth + 1))
    nested = "[" * depth + "]" * depth
    return f"# {CANARY}\nversion = 1\n\n{key} = 1\nnested = {nested}\n"


def _walked(second):
    """The three lock files in the order the harvest walks them."""
    return {
        FIRST: _lock_of("alphapkg", "1.0.0", ALPHA),
        SECOND: second,
        THIRD: _lock_of("gammapkg", "3.0.0", GAMMA),
    }


def _served():
    return ServedSdists({URL_ALPHA: ALPHA, URL_BETA: BETA, URL_GAMMA: GAMMA})


def _fail_the_open(monkeypatch, path, error):
    """Make the scanned-tree open of *path* raise *error*, and no other open.

    Returns the paths whose open raised, so a row can check that it fired.
    """
    real_open = converter_plugin.open_in_scanned_tree
    raised = []

    def open_or_fail(candidate, root, **kwargs):
        if Path(candidate) == path:
            raised.append(Path(candidate))
            raise error
        return real_open(candidate, root, **kwargs)

    monkeypatch.setattr(converter_plugin, "open_in_scanned_tree", open_or_fail)
    return raised


def _fail_the_directory_check(monkeypatch, path, error):
    """Make ``Path.is_dir`` raise *error* for *path*, and for no other path.

    Before Python 3.13 the stat behind it lets a PermissionError out for a path
    below a directory the user may list and may not search, and the scan set still
    lists such a file. Injected, the row holds on every interpreter and for any user.
    Returns the paths whose check raised, so a row can check that it fired.
    """
    real_is_dir = Path.is_dir
    raised = []

    def is_dir_or_fail(self, *args, **kwargs):
        if self == path:
            raised.append(self)
            raise error
        return real_is_dir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "is_dir", is_dir_or_fail)
    return raised


def _assert_the_first_and_third_are_harvested(converter, results, served):
    """Both readable lock files are harvested: written, listed, fetched once."""
    expected = []
    for name, version, payload, label in (
        ("alphapkg", "1.0.0", ALPHA, "A"),
        ("gammapkg", "3.0.0", GAMMA, "C"),
    ):
        target = harvest_dir(converter, name, version)
        assert target.joinpath("Cargo.lock").read_bytes() == cargo_lock_of(label), name
        assert manifest_of(converter, name, version) == expected_manifest(
            name, version, sdist_url(name, version), payload
        )
        expected += [
            target.joinpath("Cargo.lock"),
            target.joinpath(HARVEST_MANIFEST_NAME),
        ]
    resolved = [path.resolve() for path in results]
    assert resolved == [path.resolve() for path in expected]
    assert served.calls == [URL_ALPHA, URL_GAMMA]
    assert converter.refused_inputs == []


def _assert_the_second_is_one_failed_input(converter, capture, error_type):
    """The second lock file is one failed input, recorded at error level."""
    (record,) = converter.failed_inputs
    assert record.path == SECOND
    assert record.kind == "input"
    assert record.accepted is False
    assert record.reason == (
        f"{SECOND} could not be read or parsed ({error_type}), so its packages "
        "are left out of the sdist harvest"
    )
    messages = ash_messages(capture)
    assert len([text for text in messages if SECOND in text]) == 1
    logged = assert_ash_warning_naming(
        capture, f"Could not convert '{SECOND}'", f"({error_type})"
    )
    assert logged.levelno == logging.ERROR
    assert_not_echoed([record.reason, *messages])


def test_three_readable_lock_files_are_all_harvested_without_a_report(
    tmp_path, monkeypatch, capture
):
    served = _served()
    lock_files = _walked(_lock_of("betapkg", "2.0.0", BETA))
    converter = harvester(tmp_path, monkeypatch, lock_files, served=served)

    results = converter.convert()

    for name, version, label in (
        ("alphapkg", "1.0.0", "A"),
        ("betapkg", "2.0.0", "B"),
        ("gammapkg", "3.0.0", "C"),
    ):
        target = harvest_dir(converter, name, version)
        assert target.joinpath("Cargo.lock").read_bytes() == cargo_lock_of(label), name
    assert len(results) == 6
    assert served.calls == [URL_ALPHA, URL_BETA, URL_GAMMA]
    assert converter.failed_inputs == []
    assert converter.refused_inputs == []
    assert_no_ash_warning(capture)


def test_an_over_nested_lock_file_is_one_failed_input_and_the_rest_are_harvested(
    tmp_path, monkeypatch, capture
):
    over_nested = _over_nested(sys.getrecursionlimit())
    with pytest.raises(RecursionError):
        tomllib.loads(over_nested)
    served = _served()
    converter = harvester(tmp_path, monkeypatch, _walked(over_nested), served=served)

    results = converter.convert()

    _assert_the_first_and_third_are_harvested(converter, results, served)
    _assert_the_second_is_one_failed_input(converter, capture, "RecursionError")


def test_an_unreadable_lock_file_is_one_failed_input_and_the_rest_are_harvested(
    tmp_path, monkeypatch, capture
):
    served = _served()
    lock_files = _walked(_lock_of("betapkg", "2.0.0", BETA))
    converter = harvester(tmp_path, monkeypatch, lock_files, served=served)
    second = tmp_path / "src" / SECOND
    denied = PermissionError(errno.EACCES, f"Permission denied {CANARY}", SECOND)
    raised = _fail_the_open(monkeypatch, second, denied)

    results = converter.convert()

    assert raised == [second]
    _assert_the_first_and_third_are_harvested(converter, results, served)
    _assert_the_second_is_one_failed_input(converter, capture, "PermissionError")
    assert not harvest_dir(converter, "betapkg", "2.0.0").exists()


def test_a_directory_check_that_fails_is_one_failed_input_and_the_rest_are_harvested(
    tmp_path, monkeypatch, capture
):
    served = _served()
    lock_files = _walked(_lock_of("betapkg", "2.0.0", BETA))
    converter = harvester(tmp_path, monkeypatch, lock_files, served=served)
    second = tmp_path / "src" / SECOND
    denied = PermissionError(errno.EACCES, f"Permission denied {CANARY}", SECOND)
    raised = _fail_the_directory_check(monkeypatch, second, denied)

    results = converter.convert()

    assert raised == [second]
    _assert_the_first_and_third_are_harvested(converter, results, served)
    _assert_the_second_is_one_failed_input(converter, capture, "PermissionError")
    assert not harvest_dir(converter, "betapkg", "2.0.0").exists()


def test_a_directory_check_that_fails_on_an_ignored_lock_file_is_not_reported(
    tmp_path, monkeypatch, capture
):
    """An ignore path names the second lock file's directory and its check raises.

    The scan set does not apply the ignore paths, so the harvest still walks the
    ignored lock file. The ignore match comes before the directory check, so the
    check is not made for it: no failed input and no warning, and the first and
    the third lock files are harvested.
    """
    served = _served()
    lock_files = _walked(_lock_of("betapkg", "2.0.0", BETA))
    converter = harvester(tmp_path, monkeypatch, lock_files, served=served)
    converter.context.config.global_settings.ignore_paths = [
        IgnorePathWithReason(path="second/", reason="third-party code")
    ]
    second = tmp_path / "src" / SECOND
    denied = PermissionError(errno.EACCES, f"Permission denied {CANARY}", SECOND)
    _fail_the_directory_check(monkeypatch, second, denied)

    results = converter.convert()

    assert converter.failed_inputs == []
    assert_no_ash_warning(capture)
    _assert_the_first_and_third_are_harvested(converter, results, served)
    assert not harvest_dir(converter, "betapkg", "2.0.0").exists()


@pytest.mark.parametrize(
    "stop",
    [KeyboardInterrupt, SystemExit],
    ids=["keyboard-interrupt", "system-exit"],
)
def test_a_request_to_stop_is_not_taken_for_a_lock_file_that_cannot_be_read(
    tmp_path, monkeypatch, stop
):
    lock_files = _walked(_lock_of("betapkg", "2.0.0", BETA))
    converter = harvester(tmp_path, monkeypatch, lock_files, served=_served())
    second = tmp_path / "src" / SECOND
    raised = _fail_the_open(monkeypatch, second, stop())

    with pytest.raises(stop):
        converter.convert()

    assert raised == [second]
    assert converter.failed_inputs == []
    assert converter.refused_inputs == []
