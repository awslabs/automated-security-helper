"""A lockfile that does not decode gives no identity, so a package-scoped
suppression cannot hide a finding located in it.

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
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_not_echoed,
)

pytestmark = [pytest.mark.unit]

_KEY = "node_modules/beta"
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


def _reported(tmp_path, *, undecodable: bool) -> int:
    """How many of the finding's copies stay reported after the suppression."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / _LOCK).write_bytes(_lockfile_bytes(undecodable=undecodable))
    entry = NpmLockIndex(root).entry(_LOCK, _KEY)
    finding = FlatVulnerability(
        id="finding-1",
        title="Test finding",
        description="Test finding",
        severity="HIGH",
        scanner="trivy",
        scanner_type="SCA",
        rule_id="CVE-2020-0001",
        file_path=_LOCK,
        package_name=entry.name if entry else None,
        package_version=entry.version if entry else None,
        package_path=install_path(_LOCK, entry.key) if entry else None,
    )
    suppression = AshSuppression(
        rule_id="CVE-2020-0001",
        path="**",
        package_path="node_modules/beta",
        reason="accepted for this copy",
    )
    suppressed, _ = should_suppress_finding(finding, [suppression])
    return 0 if suppressed else 1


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
