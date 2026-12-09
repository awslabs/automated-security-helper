# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""trivy-repo's Terraform module fetch reports nothing found in a downloaded module.

With the operator's ``fetch_terraform_modules`` on and ASH online, trivy fetches the
modules the scanned ``.tf`` files name. ``--tf-exclude-downloaded-modules`` marks
every result whose module source is not local as ignored, and trivy's report keeps
failures only, so such a result reaches neither the SARIF nor the JSON report. Both
trivy children of the scan, the scan and its second, JSON run, carry the flag exactly
once. A scan whose Terraform checks are left out (the fetch off, or ASH offline with
the option on or off) carries none, and starts each child with the argv listed below.
"""

from __future__ import annotations

import pytest

from automated_security_helper.models.core import ToolExtraArg
from tests.utils.trivy_repo_fetch_scan import (
    EXCLUDE_DOWNLOADED_MODULES,
    argv_shape,
    build_scanner,
    run_scan,
)

pytestmark = pytest.mark.unit

#: The first child is the scan, the second its JSON run.
EACH_CHILD = pytest.mark.parametrize("which", [0, 1], ids=["scan", "second-run"])


@pytest.fixture(autouse=True)
def _online(monkeypatch):
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    for name in ("TRIVY_CONFIG", "TRIVY_IGNOREFILE", "TRIVY_SECRET_CONFIG"):
        monkeypatch.delenv(name, raising=False)


@EACH_CHILD
def test_each_fetch_child_carries_the_exclusion_flag_once(monkeypatch, tmp_path, which):
    scanner = build_scanner(tmp_path, fetch=True)

    children = run_scan(monkeypatch, scanner)

    assert len(children) == 2
    assert children[which].count(EXCLUDE_DOWNLOADED_MODULES) == 1


def test_the_flag_is_not_repeated_when_the_scan_already_carries_it(
    monkeypatch, tmp_path
):
    scanner = build_scanner(tmp_path, fetch=True)
    scanner.args.extra_args.append(
        ToolExtraArg(key=EXCLUDE_DOWNLOADED_MODULES, value=None)
    )

    children = run_scan(monkeypatch, scanner)

    assert [child.count(EXCLUDE_DOWNLOADED_MODULES) for child in children] == [1, 1]


#: The fetch off while online, and ASH offline with the fetch on or off.
CHECKS_LEFT_OUT = pytest.mark.parametrize(
    ("offline", "fetch", "started"),
    [(False, False, 2), (True, True, 1), (True, False, 1)],
    ids=["fetch-off", "offline", "offline-fetch-off"],
)


@CHECKS_LEFT_OUT
def test_a_scan_that_leaves_the_terraform_checks_out_carries_no_exclusion_flag(
    monkeypatch, tmp_path, offline, fetch, started
):
    if offline:
        monkeypatch.setenv("ASH_OFFLINE", "YES")
    scanner = build_scanner(tmp_path, fetch=fetch)

    children = run_scan(monkeypatch, scanner)

    counts = [child.count(EXCLUDE_DOWNLOADED_MODULES) for child in children]
    assert counts == [0] * started


# ---------------------------------------------------------------------------
# The Terraform checks left out: each child's whole argv, as argv_shape writes it
# ---------------------------------------------------------------------------

#: The scan with the fetch off, online.
_FETCH_OFF_SCAN = [
    "trivy",
    "repository",
    "--skip-db-update",
    "--skip-java-db-update",
    "--skip-check-update",
    "--cache-dir",
    "--cache-backend",
    "--exit-code",
    "--misconfig-scanners",
    "--ignorefile",
    "--secret-config",
    "--config",
    "--module-dir",
    "--timeout",
    "--format",
    "sarif",
    "--scanners",
    "vuln,secret,misconfig,license",
    "--license-full",
    "--ignore-unfixed",
    "--disable-telemetry",
    "--offline-scan",
    "--skip-version-check",
    "<tmp>/repo",
    "--output",
    "<tmp>/out/scanners/trivy-repo/source/results_sarif.sarif",
]

#: Its second, JSON run.
_FETCH_OFF_SECOND_RUN = [
    "trivy",
    "repository",
    "--skip-db-update",
    "--skip-java-db-update",
    "--skip-check-update",
    "--cache-dir",
    "--cache-backend",
    "--exit-code",
    "--misconfig-scanners",
    "--ignorefile",
    "--secret-config",
    "--config",
    "--module-dir",
    "--timeout",
    "--format",
    "json",
    "--scanners",
    "misconfig",
    "--license-full",
    "--ignore-unfixed",
    "--disable-telemetry",
    "--offline-scan",
    "--skip-version-check",
    "<tmp>/repo",
    "--output",
    "<tmp>/out/scanners/trivy-repo/trivy-misconfig.json",
]

#: The scan with ASH offline, the option on or off; offline it has no second run.
_OFFLINE_SCAN = [
    "trivy",
    "repository",
    "--cache-dir",
    "--cache-backend",
    "--exit-code",
    "--misconfig-scanners",
    "--ignorefile",
    "--secret-config",
    "--config",
    "--module-dir",
    "--timeout",
    "--format",
    "sarif",
    "--scanners",
    "vuln,secret,misconfig,license",
    "--license-full",
    "--ignore-unfixed",
    "--disable-telemetry",
    "--offline-scan",
    "--skip-db-update",
    "--skip-java-db-update",
    "--skip-check-update",
    "<tmp>/repo",
    "--output",
    "<tmp>/out/scanners/trivy-repo/source/results_sarif.sarif",
]

#: Every child a scan that leaves the Terraform checks out starts, in order.
LEFT_OUT_ARGV = {
    "fetch-off": [_FETCH_OFF_SCAN, _FETCH_OFF_SECOND_RUN],
    "offline": [_OFFLINE_SCAN],
    "offline-fetch-off": [_OFFLINE_SCAN],
}


@pytest.mark.parametrize(
    ("mode", "offline", "fetch"),
    [
        ("fetch-off", False, False),
        ("offline", True, True),
        ("offline-fetch-off", True, False),
    ],
    ids=["fetch-off", "offline", "offline-fetch-off"],
)
def test_a_scan_that_leaves_the_terraform_checks_out_starts_each_child_as_listed(
    monkeypatch, tmp_path, mode, offline, fetch
):
    if offline:
        monkeypatch.setenv("ASH_OFFLINE", "YES")
    scanner = build_scanner(tmp_path, fetch=fetch)

    children = run_scan(monkeypatch, scanner)

    shapes = [argv_shape(child.argv, tmp_path) for child in children]
    assert shapes == LEFT_OUT_ARGV[mode]
