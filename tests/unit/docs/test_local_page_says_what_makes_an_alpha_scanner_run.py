"""The local tutorial says what makes an alpha scanner run.

The tutorial lists the alpha plugin modules and said a scan runs one "once
`ash_plugin_modules` names its module". Naming the module is necessary and not enough,
in two ways the code decides:

* ``confine_plugin_modules`` drops an entry that only a config file inside the scanned
  tree or a git checkout names when the module is in one of the off-host packages
  (``OFF_HOST_PLUGIN_SENDS``). Five of the listed scanners are in one, so an operator
  source has to name those, ``--ash-plugin-modules`` among them.
* ggshield's scanner config defaults ``enabled`` to False, because the scan sends the
  scanned files to GitGuardian, so a named module runs nothing until the scanner is
  turned on. No other listed scanner defaults to off.

The paragraph is written three times: in the page, in the template the version tooling
renders the page from, and in the journey file the template is generated from. The
page-side tests run over all three, and one test holds the three equal.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.unit.docs.test_page_claims import alpha_scanners, scanners_of_page

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
PAGE = REPO_ROOT / "docs" / "content" / "getting-started" / "local.md"
TEMPLATE = REPO_ROOT / "docs" / "content" / "getting-started" / "local.md.template"
JOURNEY = REPO_ROOT / "docs" / "journeys" / "getting-started-local.journey.yaml"
PLUGIN_MODULES = REPO_ROOT / "automated_security_helper" / "plugin_modules"

SOURCES = ("page", "template", "journey")
#: Where the paragraph that lists the alpha plugin modules starts.
OPENING = "A default scan runs the built-in scanners."
#: What the paragraph said, and what it says of the two conditions now.
OLD_CLAIM = "A scan runs one once `ash_plugin_modules` names its module"
ONLY_WHEN_NAMED = (
    "A scan runs one only when `ash_plugin_modules` or `--ash-plugin-modules` names "
    "its module; the [alpha plugins](../docs/plugins/alpha/index.md) page lists them."
)
GGSHIELD_STAYS_OFF = (
    "ggshield also stays off until you turn its scanner on with `enabled: true`, "
    "because it sends the scanned files to GitGuardian."
)
GGSHIELD_PACKAGE = "automated_security_helper.plugin_modules.ash_ggshield_plugins"
#: How a scanner module writes the default of its config's ``enabled``.
ENABLED_DEFAULT = re.compile(r"^    enabled: bool = (True|False)$", re.MULTILINE)


@pytest.fixture(autouse=True)
def _private_home(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A home of each test's own and no config named by the environment, so resolving
    a tree's config reads nothing of the machine's."""
    home = tmp_path_factory.mktemp("home")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    for name in ("ASH_CONFIG", "ASH_PLUGIN_MODULES"):
        monkeypatch.delenv(name, raising=False)


def _text_of(source: str) -> str:
    """The file's text; for the journey, its prose joined in order."""
    if source == "page":
        return PAGE.read_text(encoding="utf-8")
    if source == "template":
        return TEMPLATE.read_text(encoding="utf-8")
    document = yaml.safe_load(JOURNEY.read_text(encoding="utf-8"))
    return "\n".join(
        item["prose"]
        for item in document["body"]
        if isinstance(item, dict) and "prose" in item
    )


def _alpha_paragraph(source: str) -> str:
    """The paragraph that lists the alpha plugin modules, its whitespace collapsed."""
    for paragraph in re.split(r"\n\s*\n", _text_of(source)):
        if paragraph.lstrip().startswith(OPENING):
            return " ".join(paragraph.split())
    raise AssertionError(f"the {source} has no paragraph that starts {OPENING!r}")


def _listed(paragraph: str) -> dict[str, str]:
    """{scanner name: link text} for each alpha scanner page the paragraph links."""
    registered = alpha_scanners()
    listed: dict[str, str] = {}
    for text, link in re.findall(r"\[([^\]]+)\]\(([^)#]+\.md)\)", paragraph):
        found = scanners_of_page(link, registered)
        if found:
            listed[found[0]] = text
    return listed


def _off_host_scanners() -> set[str]:
    """The alpha scanners whose module is in one of the off-host packages."""
    from automated_security_helper.config.plugin_module_trust import (
        OFF_HOST_PLUGIN_PACKAGES,
    )

    off_host = {package.rsplit(".", 1)[-1] for package in OFF_HOST_PLUGIN_PACKAGES}
    registered = alpha_scanners()
    return {name for name, package in registered.items() if package in off_host}


def _joined(names: list[str]) -> str:
    """``names`` as the page lists them: commas, then ``or`` before the last."""
    return f"{', '.join(names[:-1])} or {names[-1]}"


def _config_of_a_tree_naming(parent: Path, package: str) -> Any:
    """The config a scan resolves for a tree whose own config names ``package``."""
    from automated_security_helper.config.resolve_config import resolve_config

    source = parent / "repo"
    source.mkdir(parents=True)
    document = {"project_name": "scanned", "ash_plugin_modules": [package]}
    (source / ".ash.yaml").write_text(yaml.safe_dump(document), encoding="utf-8")
    return resolve_config(source_dir=source)


def _enabled_defaults() -> dict[str, list[str]]:
    """The default each alpha scanner module gives ``enabled``, by package."""
    defaults: dict[str, list[str]] = {}
    for package in sorted(set(alpha_scanners().values())):
        values: list[str] = []
        for module in sorted((PLUGIN_MODULES / package).glob("*_scanner.py")):
            values += ENABLED_DEFAULT.findall(module.read_text(encoding="utf-8"))
        defaults[package] = values
    return defaults


@pytest.mark.parametrize("source", ["template", "journey"])
def test_the_template_and_the_journey_carry_the_pages_paragraph(source: str) -> None:
    page = _alpha_paragraph("page")
    assert _alpha_paragraph(source) == page, f"the {source} and the page differ"


@pytest.mark.parametrize("source", SOURCES)
def test_no_file_says_naming_the_module_is_enough_to_run_an_alpha_scanner(
    source: str,
) -> None:
    paragraph = _alpha_paragraph(source)
    assert OLD_CLAIM not in paragraph, f"the {source} still says it"


@pytest.mark.parametrize("source", SOURCES)
def test_each_file_says_an_alpha_scanner_runs_only_when_its_module_is_named(
    source: str,
) -> None:
    paragraph = _alpha_paragraph(source)
    assert ONLY_WHEN_NAMED in paragraph, f"the {source} does not say it"
    # The paragraph lists every scanner whose module a scan loads only when it is
    # named, which is what "one" in the sentence stands for.
    assert set(_listed(paragraph)) == set(alpha_scanners())


@pytest.mark.parametrize("source", SOURCES)
def test_each_file_names_the_scanners_whose_modules_a_repositorys_config_cannot_name(
    source: str,
) -> None:
    paragraph = _alpha_paragraph(source)
    listed = _listed(paragraph)
    names = [listed.get(name, name) for name in _off_host_scanners()]
    assert len(names) > 1, "no two alpha scanners are in off-host packages"
    expected = (
        "A repository's own config file can't name the modules of "
        f"{_joined(sorted(names, key=str.lower))}, so pass those with "
        "`--ash-plugin-modules`."
    )
    assert expected in paragraph, f"the {source} does not say: {expected}"


def test_a_repositorys_config_cannot_name_the_module_of_an_off_host_alpha_scanner(
    tmp_path: Path,
) -> None:
    from automated_security_helper.config.plugin_module_trust import (
        OFF_HOST_PLUGIN_SENDS,
    )

    scanners = _off_host_scanners()
    assert scanners, "no alpha scanner is in an off-host package: nothing was read"
    registered = alpha_scanners()
    for name in sorted(scanners):
        package = f"automated_security_helper.plugin_modules.{registered[name]}"
        config = _config_of_a_tree_naming(tmp_path / name, package)
        assert package not in config.ash_plugin_modules, name
        reason = OFF_HOST_PLUGIN_SENDS[package]
        assert config._dropped_plugin_modules == [(package, reason)], name


@pytest.mark.parametrize("source", SOURCES)
def test_each_file_says_ggshield_stays_off_until_its_scanner_is_turned_on(
    source: str,
) -> None:
    from automated_security_helper.config.plugin_module_trust import (
        OFF_HOST_PLUGIN_SENDS,
    )
    from automated_security_helper.plugin_modules.ash_ggshield_plugins.ggshield_scanner import (
        GgshieldScannerConfig,
    )

    paragraph = _alpha_paragraph(source)
    assert GGSHIELD_STAYS_OFF in paragraph, f"the {source} does not say it"
    assert GgshieldScannerConfig().enabled is False
    assert "GitGuardian" in OFF_HOST_PLUGIN_SENDS[GGSHIELD_PACKAGE]


def test_ggshield_is_the_only_alpha_scanner_whose_config_defaults_to_off() -> None:
    defaults = _enabled_defaults()
    assert defaults, "the registry names no alpha scanner: nothing was read"
    for package, values in defaults.items():
        assert len(values) == 1, (package, values)
    off = [package for package, values in defaults.items() if values == ["False"]]
    assert off == ["ash_ggshield_plugins"], off
