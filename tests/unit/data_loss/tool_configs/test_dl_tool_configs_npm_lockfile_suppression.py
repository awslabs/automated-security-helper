"""A lockfile that is not read as written gives no identity, so a package-scoped
suppression cannot hide a finding located in it.

Three shapes are covered: a lockfile that does not decode, a lockfile that
writes a ``packages`` key twice, and one with a ``packages`` entry that is not an
object, where an entry left out would let the name and version lookup see one
copy of a package where the file holds two.

The seam is the one production uses: NpmLockIndex.entries reads the lockfile
under the scan root, the converters write package_path from the entry they find
(install_path), and should_suppress_finding matches a suppression's
package_path against the finding's. The converters themselves belong to the
scanner-output tests, so the finding is built here the way they build it.
"""

import json

import pytest

from automated_security_helper.models.core import AshSuppression
from automated_security_helper.models.flat_vulnerability import FlatVulnerability
from automated_security_helper.utils.package_identity import NpmLockIndex, install_path
from automated_security_helper.utils.suppression_matcher import should_suppress_finding
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    json_text,
    json_text_with_repeated_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = [pytest.mark.unit]

_KEY = "node_modules/beta"
_NESTED = "node_modules/a/node_modules/beta"
_LOCK = "package-lock.json"


def _lockfile_bytes(*, undecodable: bool) -> bytes:
    document = {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo"},
            _KEY: {"version": "2.0.0", "description": CANARY + "@@"},
        },
    }
    data = (json.dumps(document, indent=2) + "\n").encode("utf-8")
    return data.replace(b"@@", bytes([0xE9]) if undecodable else b"ok")


def _finding(name, version, path, *, scanner="trivy") -> FlatVulnerability:
    return FlatVulnerability(
        id="finding-1",
        title="Test finding",
        description="Test finding",
        severity="HIGH",
        scanner=scanner,
        scanner_type="SCA",
        rule_id="CVE-2020-0001",
        file_path=_LOCK,
        package_name=name,
        package_version=version,
        package_path=path,
    )


def _still_reported(finding, package_path) -> int:
    """1 when a suppression scoped to ``package_path`` leaves the finding
    reported, 0 when it hides it."""
    suppression = AshSuppression(
        rule_id="CVE-2020-0001",
        path="**",
        package_path=package_path,
        reason="accepted for this copy",
    )
    suppressed, _ = should_suppress_finding(finding, [suppression])
    return 0 if suppressed else 1


def _reported(tmp_path, *, undecodable: bool) -> int:
    """How many of the finding's copies stay reported after the suppression."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / _LOCK).write_bytes(_lockfile_bytes(undecodable=undecodable))
    entry = NpmLockIndex(root).entry(_LOCK, _KEY)
    finding = _finding(
        entry.name if entry else None,
        entry.version if entry else None,
        install_path(_LOCK, entry.key) if entry else None,
    )
    return _still_reported(finding, _KEY)


def test_control_a_lockfile_that_decodes_lets_the_suppression_match(tmp_path):
    assert _reported(tmp_path, undecodable=False) == 0


def test_a_lockfile_that_does_not_decode_leaves_the_finding_reported(tmp_path, capture):
    # At the base the lockfile read as None, so the finding carried no
    # package_path and stayed reported; reading it past the bad byte gave it
    # one and the suppression hid it.
    assert _reported(tmp_path, undecodable=True) == 1
    assert_ash_warning_naming(
        capture, "package-lock.json", "not UTF-8", "gives no package identity"
    )
    assert_not_echoed(ash_messages(capture))


_TWO_COPIES = {
    "name": "demo",
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "demo"},
        "node_modules/a": {"version": "1.0.0"},
        _KEY: {"version": "2.0.0"},
        _NESTED: {"version": "2.0.0"},
    },
}


def _name_version_path(root, name, version):
    """The path a grype result gets: the one entry with this name and version,
    or no path when none or several match."""
    entry = NpmLockIndex(root).unique_by_name_version(_LOCK, name, version)
    return install_path(_LOCK, entry.key) if entry else None


def _write_lockfile(tmp_path, document, *, repeating=None):
    root = tmp_path / "tree"
    root.mkdir()
    if repeating is None:
        text = json_text(document)
    else:
        text = json_text_with_repeated_member(document, *repeating)
    (root / _LOCK).write_text(text, encoding="utf-8", newline="")
    return root


def test_control_two_copies_of_one_version_claim_no_path(tmp_path, capture):
    root = _write_lockfile(tmp_path, _TWO_COPIES)
    assert NpmLockIndex(root).unique_by_name_version(_LOCK, "beta", "2.0.0") is None
    finding = _finding("beta", "2.0.0", _name_version_path(root, "beta", "2.0.0"))
    assert _still_reported(finding, _NESTED) == 1
    assert_no_ash_warning(capture)


def test_control_one_copy_of_a_version_claims_its_path(tmp_path):
    only_nested = {
        **_TWO_COPIES,
        "packages": {k: v for k, v in _TWO_COPIES["packages"].items() if k != _KEY},
    }
    root = _write_lockfile(tmp_path, only_nested)
    path = _name_version_path(root, "beta", "2.0.0")
    assert path == _NESTED
    assert _still_reported(_finding("beta", "2.0.0", path), _NESTED) == 0


def _top_level_copy_not_an_object(value):
    """The two-copies lockfile with the top-level copy written as ``value``."""
    packages = dict(_TWO_COPIES["packages"])
    packages[_KEY] = value
    return {**_TWO_COPIES, "packages": packages}


def test_an_entry_that_is_not_an_object_leaves_the_lookup_no_single_copy(tmp_path):
    # The top-level copy is written as a bare version string, beside the nested
    # copy. A reader that leaves it out sees the nested copy alone.
    root = _write_lockfile(tmp_path, _top_level_copy_not_an_object("2.0.0"))
    assert NpmLockIndex(root).unique_by_name_version(_LOCK, "beta", "2.0.0") is None


def test_an_entry_that_is_not_an_object_does_not_let_a_suppression_hide_a_finding(
    tmp_path,
):
    # A finding by name and version, as grype reports it, may be about the
    # top-level copy. The nested copy's path must not be written for it, or a
    # suppression scoped to the nested copy hides it.
    root = _write_lockfile(tmp_path, _top_level_copy_not_an_object("2.0.0"))
    path = _name_version_path(root, "beta", "2.0.0")
    finding = _finding("beta", "2.0.0", path, scanner="grype")
    assert _still_reported(finding, _NESTED) == 1, f"the finding got the path {path!r}"


def test_a_repeated_key_leaves_the_name_version_lookup_no_single_copy(tmp_path):
    # The file holds the top-level copy (written twice) and the nested copy. A
    # reader that leaves the repeated key out sees the nested copy alone.
    root = _write_lockfile(
        tmp_path,
        _TWO_COPIES,
        repeating=("/packages/node_modules~1beta", {"version": "2.0.0"}),
    )
    assert NpmLockIndex(root).unique_by_name_version(_LOCK, "beta", "2.0.0") is None


def test_a_repeated_key_does_not_let_a_suppression_for_another_copy_hide_a_finding(
    tmp_path,
):
    # A finding by name and version, as grype reports it, is about either copy.
    # The path of the nested copy must not be written for it, or a suppression
    # scoped to the nested copy hides it.
    root = _write_lockfile(
        tmp_path,
        _TWO_COPIES,
        repeating=("/packages/node_modules~1beta", {"version": "2.0.0"}),
    )
    path = _name_version_path(root, "beta", "2.0.0")
    finding = _finding("beta", "2.0.0", path, scanner="grype")
    assert _still_reported(finding, _NESTED) == 1, f"the finding got the path {path!r}"
