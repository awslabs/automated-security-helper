# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""No committed config suppresses secret or GitHub Actions findings by directory glob.

Why this file exists
--------------------
.ash/.ash.yaml used to carry ``SECRET-*`` over ``tests/**`` and ``scripts/**``,
and ``yaml.github-actions.security.*`` over ``.github/**/*.yml``. Removing them
surfaced 61 findings the globs had been hiding, among them seven shell-injection
sinks in a composite action, a ``curl | sh`` install step, and seven actions
referenced by mutable tag. None of those had been read by anyone, because a glob
over a directory suppresses findings in files that do not exist yet as readily
as the ones its author looked at.

The decisions now sit on the lines they cover: ``# pragma: allowlist secret`` for
detect-secrets, a code fix for each Actions finding. This test keeps it that way.
A suppression for either rule family must name a file, so a secret or an
injection added to a new file is reported instead of inheriting someone else's
justification.

What counts as a directory glob
-------------------------------
``**`` anywhere, a wildcard in any directory component, or a final component
that is nothing but wildcards. The last two are here because ASH matches
non-``**`` patterns with ``fnmatch``, whose ``*`` also matches ``/``: ``tests/*``
covers ``tests/a/b/c.py`` exactly as ``tests/**`` does, so a guard that only
looked for ``**`` could be walked around by deleting one character. A wildcard
inside a file name (``test_secret_masking*.py``) is still allowed; it names files
in one directory.

A rule pattern belongs to a guarded family if it matches any probe rule id below
under ASH's own rule matcher. That includes a missing rule id and ``*``, which
match every rule and so hide secrets as well as anything else.

The sdist-lock harvest manifests
--------------------------------
The sdist-lock harvester writes a provenance manifest (``harvest-manifest.json``)
beside each lockfile it extracts. It records the sdist's sha256 digest the way
uv.lock spells it, ``sha256:`` and then the hex digits. detect-secrets' hex detector
reads a quoted string made entirely of hex digits, so it does not report that
spelling, and the configuration needs no suppression for a manifest.
tests/unit/utils/test_sdist_harvest_manifest_digest_spelling.py measures that,
against a control line in the bare spelling.

The manifest used to write the bare hex, and the default self-scan reported the
digest in every manifest as a secret. ``.ash.yaml`` suppressed it with 22 entries,
one for each of 11 manifests under each of the two output directories a scan writes
to (the default one inside the scanned tree, and ``/out`` for a container scan),
because a secret rule may not be suppressed by a directory glob (the guard above).
Each entry was pinned to line 6. A key added above the digest would have moved it,
and every entry would then have excused a line that held no finding while the
digest was reported again.

What the manifest check does
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
* No committed config has a suppression for the hex rule on a path that names a
  harvest manifest. An entry would excuse a finding the detector does not make, by
  a line the serializer can move. A manifest that is reported again means the
  digest's spelling changed: the spelling test names it, and the serializer is what
  to fix, not the configuration.
* The check reads a rule the way ASH's own matcher does: a spelling that covers the
  hex rule (``secret-hex-*``, ``SECRET-*``, ``*``, or none at all) counts as the
  rule itself, and a path counts when it ends in the manifest's file name, wildcards
  included. It is run against an entry of each spelling, against entries it must
  leave alone and against a config on disk, and each config must carry
  suppressions at all, so a count of zero is a measurement and not a check that
  passes over nothing.
"""

from pathlib import Path

import pytest
import yaml

from automated_security_helper.utils.sdist_harvest import (
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
)
from automated_security_helper.utils.suppression_matcher import _rule_id_matches

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
ASH_CONFIG_DIR = REPO_ROOT / ".ash"

# One real rule id per detector, taken from scans of this repository. A probe
# only has to be matched by a pattern for that pattern to be guarded, so this
# list does not need to be exhaustive within a family.
PROBE_RULE_IDS = (
    "SECRET-SECRET-KEYWORD",
    "SECRET-BASE64-HIGH-ENTROPY-STRING",
    "SECRET-HEX-HIGH-ENTROPY-STRING",
    "SECRET-AWS-ACCESS-KEY",
    "SECRET-JSON-WEB-TOKEN",
    "yaml.github-actions.security.run-shell-injection.run-shell-injection",
    "yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell",
    "yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag",
)

WILDCARD_CHARS = ("*", "?", "[")


def _config_files() -> list[Path]:
    in_ash_dir = [
        p for p in ASH_CONFIG_DIR.iterdir() if p.is_file() and p.suffix == ".yaml"
    ]
    return sorted([REPO_ROOT / ".ash.yaml", *in_ash_dir])


def is_directory_glob(path: str) -> bool:
    if "**" in path:
        return True
    *directories, name = path.split("/")
    if any(c in d for d in directories for c in WILDCARD_CHARS):
        return True
    return name != "" and all(c in "*?" for c in name)


def is_guarded_rule(rule_id: str | None) -> bool:
    pattern = rule_id or "*"
    return any(_rule_id_matches(probe, pattern) for probe in PROBE_RULE_IDS)


def broad_guarded_suppressions(config: dict) -> list[dict]:
    suppressions = (config.get("global_settings") or {}).get("suppressions") or []
    return [
        s
        for s in suppressions
        if is_guarded_rule(s.get("rule_id")) and is_directory_glob(s.get("path", ""))
    ]


def test_the_repository_ships_config_files_to_check():
    # Without this the parametrized test below collects zero cases and passes.
    names = {p.name for p in _config_files()}
    assert {".ash.yaml", ".ash_alpha_plugins.yaml"} <= names


@pytest.mark.parametrize("config_path", _config_files(), ids=lambda p: p.name)
def test_no_directory_glob_suppresses_secret_or_actions_rules(config_path):
    config = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    offenders = [
        f"{s.get('rule_id') or '*'} on {s['path']}"
        for s in broad_guarded_suppressions(config)
    ]
    assert offenders == [], (
        f"{config_path.name} suppresses secret or GitHub Actions findings across a "
        "directory. Mark the line instead (`# pragma: allowlist secret`, "
        "`# nosemgrep: <rule>`), fix the finding, or name the one file with "
        f"line_start/line_end and a reason: {offenders}"
    )


# Negative controls: the predicates above, fed configs whose verdict is known.


@pytest.mark.parametrize(
    "rule_id, path",
    [
        ("SECRET-*", "tests/**"),
        ("SECRET-*", "scripts/**"),
        ("SECRET-SECRET-KEYWORD", "tests/**"),
        ("yaml.github-actions.security.*", ".github/**/*.yml"),
        (
            "yaml.github-actions.security.run-shell-injection.run-shell-injection",
            "ash-agent-plugins/**/.github/**/*.yml",
        ),
        # fnmatch's "*" crosses "/", so these are as broad as "**".
        ("SECRET-*", "tests/*"),
        ("SECRET-HEX-HIGH-ENTROPY-STRING", ".ash/ash_output*/reports/*.json"),
        # A universal rule hides secrets too.
        ("*", "tests/test_data/**"),
        (None, "docs/**"),
        # The glob that once covered every sdist-lock harvest manifest.
        (
            "SECRET-HEX-HIGH-ENTROPY-STRING",
            "**/sdist-lock-harvester/sdist-locks/**/harvest-manifest.json",
        ),
    ],
)
def test_a_directory_glob_on_a_guarded_rule_is_reported(rule_id, path):
    entry = {"path": path, "reason": "probe"}
    if rule_id is not None:
        entry["rule_id"] = rule_id
    config = {"global_settings": {"suppressions": [entry]}}
    assert broad_guarded_suppressions(config) == [entry]


@pytest.mark.parametrize(
    "rule_id, path",
    [
        # Line-level and single-file entries are what the guard asks for.
        ("SECRET-SECRET-KEYWORD", "tests/unit/utils/test_secret_masking.py"),
        ("SECRET-HEX-HIGH-ENTROPY-STRING", "scripts/setup-nerdctl-linux.sh"),
        (
            "yaml.github-actions.security.run-shell-injection.run-shell-injection",
            ".github/actions/run-scan-test/action.yml",
        ),
        # A wildcard inside a file name stays within one directory.
        ("SECRET-SECRET-KEYWORD", "tests/unit/utils/test_secret_masking*.py"),
        # One file named in full (a harvest manifest's path here): a file, not a
        # directory.
        (
            "SECRET-HEX-HIGH-ENTROPY-STRING",
            ".ash/ash_output/converted/sdist-lock-harvester/sdist-locks/ruff/0.16.10/harvest-manifest.json",
        ),
        # Other rule families are out of this guard's scope.
        ("B101", "tests/**/*.py"),
        ("*:MIT", "**"),
    ],
)
def test_a_file_scoped_or_unguarded_entry_is_not_reported(rule_id, path):
    config = {
        "global_settings": {
            "suppressions": [{"rule_id": rule_id, "path": path, "reason": "probe"}]
        }
    }
    assert broad_guarded_suppressions(config) == []


def test_the_guard_reads_a_config_on_disk_the_same_way(tmp_path):
    # The parametrized repository test goes through yaml.safe_load on a real
    # file; prove that path reports a planted entry rather than only the dicts
    # built inline above.
    planted = tmp_path / ".ash.yaml"
    planted.write_text(
        "global_settings:\n"
        "  suppressions:\n"
        '    - rule_id: "SECRET-*"\n'
        '      path: "tests/**"\n'
        '      reason: "planted"\n',
        encoding="utf-8",
    )
    config = yaml.safe_load(planted.read_text(encoding="utf-8"))
    assert [s["path"] for s in broad_guarded_suppressions(config)] == ["tests/**"]


# The sdist-lock harvest manifests, the last section of the docstring.

CONFIGS = (".ash.yaml", ".ash/.ash_alpha_plugins.yaml")

RULE = "SECRET-HEX-HIGH-ENTROPY-STRING"

#: Where a scan reports a harvested file, for each output directory a scan writes
#: to: the default one, inside the scanned tree, and a container scan's ``/out``.
HARVEST_TAIL = f"converted/sdist-lock-harvester/{HARVEST_DIR_NAME}"
HARVEST_ROOT = f".ash/ash_output/{HARVEST_TAIL}"
CONTAINER_HARVEST_ROOT = f"/out/{HARVEST_TAIL}"


def manifest_path(root: str, package: str, version: str) -> str:
    """The path of one package version's manifest under a harvest root."""
    return f"{root}/{package}/{version}/{HARVEST_MANIFEST_NAME}"


EXAMPLE_PATH = manifest_path(HARVEST_ROOT, "ruff", "0.16.10")
CONTAINER_EXAMPLE_PATH = manifest_path(CONTAINER_HARVEST_ROOT, "ruff", "0.16.10")


def read_config(path: Path) -> dict:
    """A config file as this module's checks read it."""
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def suppressions_of(config: dict) -> list[dict]:
    """The entries of a config's ``global_settings.suppressions``."""
    return (config.get("global_settings") or {}).get("suppressions") or []


def manifest_secret_entries(config: dict) -> list[dict]:
    """The suppressions that cover the hex rule in a provenance manifest.

    Read by the product's own rule matcher, as the rule is read when a scan applies
    the entry: a spelling that covers the rule (``secret-hex-*``, ``SECRET-*``,
    ``*``, or none at all) counts as the rule itself. The path is selected by the
    manifest's file name, so a wildcard in the directory part or a wildcard name
    that still ends in it is read too.
    """
    return [
        entry
        for entry in suppressions_of(config)
        if HARVEST_MANIFEST_NAME in str(entry.get("path") or "")
        and _rule_id_matches(RULE, str(entry.get("rule_id") or "*"))
    ]


@pytest.mark.parametrize("name", CONFIGS)
def test_no_config_suppresses_the_hex_rule_in_a_harvest_manifest(name):
    config = read_config(REPO_ROOT / name)
    assert suppressions_of(config), (
        f"{name} carries no suppressions; the check below would pass over nothing"
    )

    entries = manifest_secret_entries(config)

    assert entries == [], (
        f"{name} suppresses the hex rule in a harvest manifest: "
        f"{[entry.get('path') for entry in entries]}. The manifest writes its digest "
        "as sha256:<hex>, which the detector does not read, so an entry excuses a "
        "finding that is not made, by a line the serializer can move. If a manifest "
        "is reported again, the spelling changed: "
        "tests/unit/utils/test_sdist_harvest_manifest_digest_spelling.py names it."
    )


# Controls: the check above, fed configs whose verdict is known.


@pytest.mark.parametrize(
    "path",
    [EXAMPLE_PATH, CONTAINER_EXAMPLE_PATH],
    ids=["default-output", "container-output"],
)
def test_a_planted_manifest_entry_in_a_config_on_disk_is_found(tmp_path, path):
    # The repository check reads a config with yaml.safe_load and hands it to the
    # selector; prove that route reports a planted entry rather than only the dicts
    # built inline below.
    planted = tmp_path / ".ash.yaml"
    planted.write_text(
        "global_settings:\n"
        "  suppressions:\n"
        f"    - rule_id: {RULE}\n"
        f"      path: {path}\n"
        "      line_start: 6\n"
        "      line_end: 6\n"
        '      reason: "planted"\n',
        encoding="utf-8",
    )

    found = manifest_secret_entries(read_config(planted))

    assert [entry["path"] for entry in found] == [path]


@pytest.mark.parametrize(
    "rule_id",
    [RULE, RULE.lower(), "SECRET-HEX-*", "SECRET-*", "*", None],
)
def test_the_selector_sees_every_rule_spelling_that_covers_the_hex_rule(rule_id):
    entry = {"path": EXAMPLE_PATH, "reason": "probe"}
    if rule_id is not None:
        entry["rule_id"] = rule_id
    config = {"global_settings": {"suppressions": [entry]}}
    assert manifest_secret_entries(config) == [entry]


@pytest.mark.parametrize(
    "path",
    [
        f"**/sdist-lock-harvester/{HARVEST_DIR_NAME}/**/{HARVEST_MANIFEST_NAME}",
        f"{HARVEST_ROOT}/*/0.16.10/{HARVEST_MANIFEST_NAME}",
        f"{HARVEST_ROOT}/ruff/*/{HARVEST_MANIFEST_NAME}",
        f"{CONTAINER_HARVEST_ROOT}/ruff/0.16.10/*{HARVEST_MANIFEST_NAME}",
    ],
    ids=[
        "recursive-glob",
        "wildcard-package",
        "wildcard-version",
        "wildcard-before-the-name",
    ],
)
def test_the_selector_reads_a_wildcard_path_that_ends_in_the_manifests_name(path):
    entry = {"rule_id": RULE, "path": path, "reason": "probe"}
    config = {"global_settings": {"suppressions": [entry]}}
    assert manifest_secret_entries(config) == [entry]


@pytest.mark.parametrize(
    "rule_id, path",
    [
        # Another rule in a manifest.
        ("B101", EXAMPLE_PATH),
        ("SECRET-AWS-ACCESS-KEY", EXAMPLE_PATH),
        ("SECRET-AWS-ACCESS-KEY", CONTAINER_EXAMPLE_PATH),
        # The hex rule in another file.
        (RULE, f"{HARVEST_ROOT}/ruff/0.16.10/Cargo.lock"),
        (RULE, f"{CONTAINER_HARVEST_ROOT}/ruff/0.16.10/Cargo.lock"),
        (RULE, "scripts/setup-nerdctl-linux.sh"),
    ],
)
def test_the_selector_leaves_other_entries_alone(rule_id, path):
    config = {
        "global_settings": {
            "suppressions": [{"rule_id": rule_id, "path": path, "reason": "probe"}]
        }
    }
    assert manifest_secret_entries(config) == []
