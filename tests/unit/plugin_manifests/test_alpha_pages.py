# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Each alpha scanner's manifest owns one docs page that scanner_page() can find.

The scanner reference and the support matrix link a scanner to its own page in the
docs tree through ``scanner_page()`` in scripts/generate_scanner_reference.py. For an
alpha scanner it looks in docs/content/docs/plugins/alpha for
``<scanner name>-plugin.md`` and then for ``<module>-plugin.md``, where ``<module>``
is the plugin package's name without ``ash_`` and ``_plugins`` and with ``_`` read as
``-``. A page named any other way gets no link, and nothing else notices.

So each alpha manifest is held to two things:

* its ``file_ownership`` names exactly one plugin page in that folder, plus at most a
  ``-setup`` companion (the setup guide of Snyk Code is one), which is not linked and
  does not count as a second page;
* ``scanner_page()`` resolves the scanner to that very page, given the plugin object
  the reference generator builds for it.

The manifests are read from ``plugin_manifests/alpha.py``, never from a list in this
file, so a scanner that is admitted gets its own test id with no edit here. The
built-in manifests are not read: they own no page in the alpha folder.

The real tree has no manifest that breaks the rule, so the rule is shown to fail on
planted manifests in a temporary docs root: a page named by neither form, a page the
tree does not have, a second page, no page, only a companion, and a page that a page of
the other form shadows. Each rule also has twins that must pass.

The two scripts are not a package, so the test loads them by path. It imports the
plugin packages, which is why it needs the project's Python environment.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path, PurePosixPath
from types import ModuleType, SimpleNamespace

import pytest

from automated_security_helper.base.plugin_manifest import (
    BUNDLED_VERSION,
    MANIFEST_SCHEMA_VERSION,
    EntryPoints,
    PluginTier,
    ScannerManifest,
    resolve_ref,
)
from automated_security_helper.plugin_manifests import alpha, builtin, manifest_for

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
PLUGIN_ROOT = "automated_security_helper.plugin_modules"
SOURCE_ROOT = "automated_security_helper/plugin_modules"
#: Where a docs tree keeps one page per alpha scanner, relative to its root. The
#: generator names the same folder; a test below keeps the two together.
ALPHA_PAGES = "docs/content/docs/plugins/alpha"
#: A page named ``<page>-setup.md`` is a companion of a scanner's page, not a page.
SETUP_SUFFIX = "-setup"

#: The manifests of alpha.py, read once so that each one gets its own test id.
ALPHA_MANIFESTS = alpha.MANIFESTS


def _load_by_path(patch: pytest.MonkeyPatch, name: str) -> ModuleType:
    """``scripts/<name>.py`` executed from its path and registered under its own name.

    ``scanner_page()`` imports ``_plugin_reference`` by that bare name when it runs,
    so the copy loaded here is the one it uses. The patch puts back whatever entry
    the name had before when the fixture that made it ends.
    """
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    patch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def scripts():
    """What the reference generator hands ``scanner_page()``, loaded by path.

    ``generate()`` builds its plugin objects with ``discover("scanner")``, so this does
    too, and keeps the objects by scanner class. ``instantiate()`` is left out because
    ``scanner_page()`` reads only a plugin's ``builtin``, ``name`` and ``package``,
    none of which needs an instance.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(SCRIPTS_DIR))
        plugin_reference = _load_by_path(patch, "_plugin_reference")
        reference = _load_by_path(patch, "generate_scanner_reference")
        yield SimpleNamespace(
            scanner_page=reference.scanner_page,
            alpha_pages=reference.ALPHA_PAGES,
            plugin_type=plugin_reference.Plugin,
            registered={
                plugin.cls: plugin for plugin in plugin_reference.discover("scanner")
            },
        )


def _owned_pages(manifest: ScannerManifest) -> tuple[list[str], list[str]]:
    """The plugin pages a manifest owns in the alpha folder, and its companions.

    Both are repository-relative paths from ``file_ownership``. A page is a Markdown
    file directly inside the folder, which is where ``scanner_page()`` looks. One whose
    name ends in ``-setup`` is a companion and not a page.
    """
    pages: list[str] = []
    companions: list[str] = []
    for path in manifest.file_ownership:
        owned = PurePosixPath(path)
        if owned.parent.as_posix() != ALPHA_PAGES or owned.suffix != ".md":
            continue
        (companions if owned.stem.endswith(SETUP_SUFFIX) else pages).append(path)
    return pages, companions


def _plugin_of(scripts: SimpleNamespace, manifest: ScannerManifest) -> object:
    """The plugin object the generator hands ``scanner_page()`` for this scanner."""
    plugin = scripts.registered.get(resolve_ref(manifest.entry_points.scanner))
    assert plugin is not None, (
        f"the manifest of {manifest.name!r} names {manifest.entry_points.scanner}, "
        "which no plugin package registers in ASH_SCANNERS, so the reference "
        "generator never asks scanner_page() about it"
    )
    return plugin


def _page_problem(
    scripts: SimpleNamespace,
    manifest: ScannerManifest,
    plugin: object,
    docs_root: Path,
) -> str | None:
    """What is wrong with the page a manifest owns, in one sentence; None if right."""
    pages, _companions = _owned_pages(manifest)
    scanner = repr(manifest.name)
    if not pages:
        return (
            f"the manifest of {scanner} owns no plugin page in {ALPHA_PAGES}; add its "
            "page to file_ownership (a -setup companion is not the page)"
        )
    if len(pages) > 1:
        listed = ", ".join(pages)
        return (
            f"the manifest of {scanner} owns {len(pages)} plugin pages in "
            f"{ALPHA_PAGES} ({listed}); an alpha scanner owns one, plus at most a "
            "-setup companion"
        )
    (owned,) = pages
    resolved = scripts.scanner_page(plugin, docs_root)
    if resolved is None:
        return (
            f"scanner_page() finds no page for {scanner}: the page its manifest owns, "
            f"{owned}, is not in the tree, or is named by neither form it looks for "
            "(<scanner name>-plugin.md, then <module>-plugin.md). Rename the page, or "
            "teach scanner_page() the form."
        )
    found = resolved.relative_to(docs_root).as_posix()
    if found != owned:
        return (
            f"scanner_page() resolves {scanner} to {found}, not to the page its "
            f"manifest owns, {owned}"
        )
    return None


def _planted_manifest(*owned: str) -> ScannerManifest:
    """An alpha manifest for a scanner that does not exist, owning the named pages.

    It is built as ``alpha.py`` builds one, without the provisioning rows. ``owned``
    are file names inside the alpha folder.
    """
    module = f"{PLUGIN_ROOT}.ash_planted_plugins"
    return ScannerManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        name="planted-scan",
        version=BUNDLED_VERSION,
        aliases=(),
        tier=PluginTier.ALPHA,
        default_enabled=False,
        plugin_module=module,
        entry_points=EntryPoints(scanner=f"{module}.planted_scanner:PlantedScanner"),
        options_model=f"{module}.planted_scanner:PlantedScannerConfigOptions",
        file_ownership=(
            f"{SOURCE_ROOT}/ash_planted_plugins",
            *(f"{ALPHA_PAGES}/{page}" for page in owned),
        ),
    )


def _planted_plugin(scripts: SimpleNamespace, manifest: ScannerManifest) -> object:
    """The generator's own plugin type, filled in for the planted scanner's package."""
    return scripts.plugin_type(
        cls=object,
        package=manifest.plugin_module,
        kind="scanner",
        config_cls=None,
        name=manifest.name,
        enabled=True,
        options_cls=None,
    )


def _docs_root(tmp_path: Path, *pages: str) -> Path:
    """A docs root whose alpha folder holds the named files."""
    folder = tmp_path / ALPHA_PAGES
    folder.mkdir(parents=True)
    for page in pages:
        (folder / page).write_text(f"# {page}\n", encoding="utf-8")
    return tmp_path


# --------------------------------------------------------------------------- #
# The shipped manifests
# --------------------------------------------------------------------------- #


# The name leaves out scanner_page on purpose. The suite's report redaction masks
# any twelve characters of the running test's id wherever a failure prints them, so
# a name that held the word would print it as <value> in the message below.
@pytest.mark.parametrize("manifest", ALPHA_MANIFESTS, ids=lambda m: m.name)
def test_an_alpha_manifest_owns_one_page_the_generator_resolves_to(
    scripts, manifest
) -> None:
    plugin = _plugin_of(scripts, manifest)
    problem = _page_problem(scripts, manifest, plugin, REPO_ROOT)
    assert problem is None, problem


def test_the_enumeration_is_the_registry_and_not_a_copy() -> None:
    assert ALPHA_MANIFESTS, "alpha.py declares no manifest, so no test id is made"
    for manifest in ALPHA_MANIFESTS:
        assert manifest_for(manifest.name) is manifest


def test_the_folder_read_here_is_the_one_scanner_page_reads(scripts) -> None:
    assert scripts.alpha_pages.as_posix() == ALPHA_PAGES


# --------------------------------------------------------------------------- #
# Must not flag
# --------------------------------------------------------------------------- #


def test_the_setup_companion_of_snyk_code_is_not_a_second_page(scripts) -> None:
    by_name = {manifest.name: manifest for manifest in ALPHA_MANIFESTS}
    assert "snyk-code" in by_name, (
        "snyk-code left alpha.py, so this control has no case to read"
    )
    manifest = by_name["snyk-code"]
    pages, companions = _owned_pages(manifest)
    assert len(pages) == 1 and len(companions) == 1, (pages, companions)
    plugin = _plugin_of(scripts, manifest)
    problem = _page_problem(scripts, manifest, plugin, REPO_ROOT)
    assert problem is None, problem


def test_a_builtin_manifest_is_not_read() -> None:
    builtin_names = {manifest.name for manifest in builtin.MANIFESTS}
    assert builtin_names, "builtin.py declares no manifest, so nothing is shown here"
    assert builtin_names.isdisjoint(manifest.name for manifest in ALPHA_MANIFESTS)
    # Reading one would read as "owns no plugin page", a defect no built-in scanner
    # can have, because its page is not in the alpha folder.
    for manifest in builtin.MANIFESTS:
        assert _owned_pages(manifest) == ([], []), manifest.name


PLANTED_ACCEPTED = [
    pytest.param(("planted-scan-plugin.md",), id="the-scanner-name-form"),
    pytest.param(("planted-plugin.md",), id="the-module-form"),
    pytest.param(
        ("planted-scan-plugin.md", "planted-scan-plugin-setup.md"),
        id="the-name-form-with-a-setup-companion",
    ),
    pytest.param(
        ("planted-plugin.md", "planted-plugin-setup.md"),
        id="the-module-form-with-a-setup-companion",
    ),
]


@pytest.mark.parametrize("owned", PLANTED_ACCEPTED)
def test_a_planted_manifest_that_keeps_the_rule_is_not_flagged(
    scripts, tmp_path, owned
) -> None:
    manifest = _planted_manifest(*owned)
    docs_root = _docs_root(tmp_path, *owned)
    plugin = _planted_plugin(scripts, manifest)
    problem = _page_problem(scripts, manifest, plugin, docs_root)
    assert problem is None, problem


# --------------------------------------------------------------------------- #
# Must flag
# --------------------------------------------------------------------------- #

PLANTED_FLAGGED = [
    pytest.param(
        ("planted_scan-plugin.md",),
        ("planted_scan-plugin.md",),
        "scanner_page() finds no page",
        id="a-page-named-by-neither-form",
    ),
    pytest.param(
        ("planted-scan-plugin.md",),
        (),
        "scanner_page() finds no page",
        id="a-page-the-tree-does-not-have",
    ),
    pytest.param(
        ("planted-scan-plugin.md", "planted-scan-guide.md"),
        ("planted-scan-plugin.md", "planted-scan-guide.md"),
        "owns 2 plugin pages",
        id="a-second-plugin-page",
    ),
    pytest.param(
        (),
        ("planted-scan-plugin.md",),
        "owns no plugin page",
        id="no-plugin-page",
    ),
    pytest.param(
        ("planted-scan-plugin-setup.md",),
        ("planted-scan-plugin-setup.md",),
        "owns no plugin page",
        id="only-a-setup-companion",
    ),
    pytest.param(
        ("planted-plugin.md",),
        ("planted-scan-plugin.md", "planted-plugin.md"),
        "scanner_page() resolves 'planted-scan' to",
        id="a-page-the-other-form-shadows",
    ),
]


@pytest.mark.parametrize(("owned", "on_disk", "expected"), PLANTED_FLAGGED)
def test_a_planted_manifest_that_breaks_the_rule_is_flagged(
    scripts, tmp_path, owned, on_disk, expected
) -> None:
    manifest = _planted_manifest(*owned)
    docs_root = _docs_root(tmp_path, *on_disk)
    plugin = _planted_plugin(scripts, manifest)
    problem = _page_problem(scripts, manifest, plugin, docs_root)
    assert problem is not None
    assert expected in problem
