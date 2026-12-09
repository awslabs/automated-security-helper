"""The check for a removed spelling imports no plugin module.

``spellings.refuse_removed_spellings`` reads a document a caller builds a
configuration from without folding it: a profile's ``override_yaml`` and a
runtime patch, which an MCP client writes, and a config override. It only checks
the document, so it must run no plugin's code. Importing a plugin module
registers its plugins in the process-wide plugin manager for the rest of the
process, and a client that names a scanner under ``scanners`` must not be able to
make that happen.

That holds through the section of a scanner ASH ships whose manifest gives no
typed section (guarddog's). The loader's fold of a file and its as-written view
read such a section as the scanner's own config class, which imports its module
and registers the scanner, as lint does. The removal check reads no such
section: an old spelling in it is left to the plugin's own model, which reads it
as the canonical key at every release (the last test below pins that).

Each test watches the modules and the scanners of a fresh interpreter, so it
starts a child Python and is an integration test: it runs with
``--run-integration``. A test that read the section in this process would leave
the scanner registered for every later test of the session.
"""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from tests.utils.helpers import importing_this_checkout

pytestmark = pytest.mark.integration

_EXCLUDED = {"path": "tests/", "reason": "vendored", "expiration": "2099-01-01"}

#: What a client can write that names guarddog's section: under the name its
#: manifest declares, under a case variant of it, as a section with no value, and
#: as the target of a ``patch`` operation.
_DOCUMENTS: Dict[str, Dict[str, Any]] = {
    "manifest-name": {
        "scanners": {"guarddog": {"options": {"excluded_paths": [_EXCLUDED]}}}
    },
    "case-variant": {
        "scanners": {"GuardDog": {"options": {"excluded_paths": [_EXCLUDED]}}}
    },
    "no-value": {"scanners": {"guarddog": None}},
    "patch-pointer": {
        "patch": [
            {
                "op": "add",
                "path": "/scanners/guarddog/options/excluded_paths/-",
                "value": _EXCLUDED,
            }
        ]
    },
}

#: The start of each child's program. ``AshConfig`` is imported before the modules
#: are counted, as the readers import it on their first call. The scanners are read
#: before the modules, so an import the first read makes is already in the count.
_PREAMBLE = """
import json, sys
from automated_security_helper.plugins import ash_plugin_manager
from automated_security_helper.plugins.loader import load_internal_plugins
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config import spellings

load_internal_plugins()


def loaded():
    return sorted(m for m in sys.modules if "plugin_modules.ash_" in m)


def registered():
    return sorted(c.__name__ for c in ash_plugin_manager.plugin_modules("scanner"))


document = json.loads(%(document)r)
scanners, modules = registered(), loaded()
assert not [m for m in modules if "guarddog" in m], modules
"""

#: The removal check changes neither the modules nor the scanners. The control
#: after it: the loader's fold of the same document does import guarddog's module,
#: so the watch above could see an import.
_WATCH = (
    _PREAMBLE
    + """
spellings.refuse_removed_spellings(document, "override_yaml", version="3.99.0")
assert registered() == scanners, sorted(set(registered()) - set(scanners))
assert loaded() == modules, sorted(set(loaded()) - set(modules))

spellings.fold_spellings(document, "cfg.yaml", version="3.99.0")
assert [m for m in loaded() if "guarddog" in m], loaded()
print("checked")
"""
)

#: The loader's fold and its as-written view read the section the same way: each
#: respells the old key, and the two documents are equal.
_AGREEMENT = (
    _PREAMBLE
    + """
folded = spellings.fold_spellings(document, "cfg.yaml", version="3.99.0")
written = spellings.fold_written_spellings(document)
assert written == folded.document, (written, folded.document)
text = json.dumps(folded.document)
assert '"expires"' in text and '"expiration"' not in text, text
print("agreed")
"""
)


#: What a config override of guarddog's excluded paths becomes when a scan builds
#: the scanner. ``apply_config_overrides`` checks the override and leaves the section
#: as it was written, with no fold and no import. ``get_plugin_config`` hands that
#: dict to the scanner's constructor (``scan_phase``), which validates it as the
#: scanner's own config class, whose ``excluded_paths`` are ``IgnorePathWithReason``
#: entries: the entry model reads the old key as ``expires`` (``check_spellings``,
#: ``renamed_field``). The release is set before anything reads it.
_DOWNSTREAM = """
import sys
import automated_security_helper

automated_security_helper.__version__ = %(version)r

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.resolve_config import apply_config_overrides

config = apply_config_overrides(AshConfig(), [%(override)r])
imported = [m for m in sys.modules if "ash_guarddog_plugins" in m]
assert not imported, imported

section = config.get_plugin_config("scanner", "guarddog")
written = section["options"]["excluded_paths"][0]
assert written.get(%(key)r) == "2099-01-01", written

from automated_security_helper.plugin_modules.ash_guarddog_plugins.guarddog_scanner import (
    GuardDogScannerConfig,
)

(entry,) = GuardDogScannerConfig.model_validate(section).options.excluded_paths
assert "expiration" not in entry.model_dump(), entry.model_dump()
print(entry.path, entry.expires)
"""


def _run(driver: str, tmp_path: Path) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(  # nosec B603 - fixed argv: this interpreter, literal probe
        [sys.executable, "-c", importing_this_checkout(driver)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("name", list(_DOCUMENTS))
def test_the_removal_check_imports_no_plugin_through_guarddogs_section(
    tmp_path: Path, name: str
) -> None:
    """guarddog's manifest gives no typed section, so the scanners segment declares
    no field for it, and reading the section as the scanner's own config class
    imports the scanner's module. A client's document names that section under any
    spelling, with or without a value, or points a ``patch`` operation at it, and
    checking it for a removed spelling must import nothing."""
    result = _run(_WATCH % {"document": json.dumps(_DOCUMENTS[name])}, tmp_path)

    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip().endswith("checked")


@pytest.mark.parametrize("name", ["manifest-name", "case-variant", "patch-pointer"])
def test_the_fold_and_its_written_view_read_guarddogs_section_alike(
    tmp_path: Path, name: str
) -> None:
    """The file as written pairs with the folded data key for key, so both read the
    section as the scanner's own config class and respell the old key in it."""
    result = _run(_AGREEMENT % {"document": json.dumps(_DOCUMENTS[name])}, tmp_path)

    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip().endswith("agreed")


@pytest.mark.parametrize("version", ["3.99.0", "4.0.0"], ids=["live", "removal"])
@pytest.mark.parametrize("key", ["expires", "expiration"])
def test_an_override_in_guarddogs_section_is_read_by_the_scanners_own_config(
    tmp_path: Path, version: str, key: str
) -> None:
    """The removal check leaves guarddog's section to the scanner's own model, so an
    excluded path an override writes under the old key is not refused at the release
    that removes it, and it is not lost: the scanner's config reads the key as the
    entry's ``expires``, the same as the canonical key, at every release. Applying
    the override imports nothing."""
    entries = [{"path": "tests/", "reason": "reviewed", key: "2099-01-01"}]
    override = "scanners.guarddog.options.excluded_paths=" + json.dumps(entries)

    result = _run(
        _DOWNSTREAM % {"version": version, "override": override, "key": key}, tmp_path
    )

    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip().endswith("tests/ 2099-01-01")
