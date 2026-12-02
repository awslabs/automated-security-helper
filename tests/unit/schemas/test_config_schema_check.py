# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The config schema checker finds each rule's breaches, and only those.

``fixtures/improper_scanner_models.py`` holds one config model per breach of one
rule, and a few proper models. The tests here pin, model by model, which rule the
checker reports and at which JSON pointer; that the proper models report nothing;
and that the baseline and the author command say what they should. A rule that
could no longer fail would pass every other test of the suite, so each rule has a
model that must trip it.

The rules are in ``schemas/config_schema_check.py``; the walk over the shipped
plugins and the author command are in ``cli/config_schema_check.py``. The tests of
both are here, since they are one feature.

The tests of the author command's ``--path`` mode run it in a child process. The
command imports the package it is given, which can register plugins, and a child
keeps that out of this process.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib
import importlib.machinery
import importlib.util
import keyword
import re
import subprocess  # nosec B404 - the test's own interpreter, fixed argv
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from automated_security_helper import plugin_modules
from automated_security_helper.base.plugin_provisioning import tool_versions
from automated_security_helper.base.scanner_plugin import ScannerPluginConfigBase
from automated_security_helper.cli import config_schema_check as command
from automated_security_helper.cli.config_schema_check import (
    ROOT_SCANNER,
    ROOT_WORKSPACE_SCANNER,
    BaselineLine,
    check_package,
    check_registry,
    compare_baseline,
    default_sources,
    enumerate_scanners,
    main,
    read_baseline,
)
from automated_security_helper.config.confinement_remedy import SET_BY_THE_OPERATOR
from automated_security_helper.plugin_manifests import scanner_manifests
from automated_security_helper.schemas import config_schema_check as checker
from automated_security_helper.schemas.config_schema_check import (
    RULES,
    GeneratedModule,
    Problem,
    RouteSources,
    body_sha256,
    check_bounded,
    check_closed,
    check_config_model,
    check_declared,
    check_declared_class,
    check_declared_manifest,
    check_defaulted,
    check_described,
    check_generates,
    check_keys,
    check_published,
    check_root_keys,
    check_route,
    check_scanner,
    check_typed,
    load_published,
    options_model_of,
    own_option_fields,
    split_generated_module,
)
from automated_security_helper.utils.tool_downloads import THIRD_PARTY_LICENSES
from tests.utils.helpers import CHILD_TIMEOUT_SECONDS, REPO_ROOT, checkout_env

FIXTURE_NAME = "ash_config_schema_fixture_models"
FIXTURE_PATH = (
    Path(__file__).resolve().parent / "fixtures" / "improper_scanner_models.py"
)


def _key(options: str, name: str) -> str:
    """The pointer of a key of an options model, in the schema of its section."""
    return f"/$defs/{options}/properties/{name}"


#: Each broken section: the one rule it breaks, and the pointers of its problems.
BROKEN: dict[str, tuple[str, frozenset[str]]] = {
    "CallableConfig": ("P2", frozenset({"", "/properties/options"})),
    "OpenNestedConfig": ("P3", frozenset({"/$defs/OpenNested"})),
    "DroppingNestedConfig": ("P3", frozenset({"/$defs/DroppingNested"})),
    "WrongTypedMapConfig": (
        "P3",
        frozenset({_key("WrongTypedMapOptions", "wrong")}),
    ),
    "KeyErrorNestedConfig": ("P3", frozenset({"/$defs/KeyErrorNested"})),
    "AttrErrorNestedConfig": ("P3", frozenset({"/$defs/AttrErrorNested"})),
    "KeyErrorExtrasConfig": ("P3", frozenset({"/$defs/KeyErrorExtras"})),
    "UnionConfig": ("P3", frozenset({"/$defs/IgnoreArm"})),
    "RenamedOpenUnionConfig": ("P3", frozenset({"/$defs/RenamedOpenArm"})),
    "AnyFieldConfig": ("P4", frozenset({_key("AnyFieldOptions", "anything")})),
    "UntypedDictConfig": ("P4", frozenset({_key("UntypedDictOptions", "bag")})),
    "UntypedListConfig": (
        "P4",
        frozenset({_key("UntypedListOptions", "listing") + "/items"}),
    ),
    "UndescribedFieldConfig": (
        "P5",
        frozenset({_key("UndescribedFieldOptions", "limit")}),
    ),
    "BareSectionConfig": (
        "P5",
        frozenset({"/properties/name", "/properties/enabled"}),
    ),
    "RequiredFieldConfig": (
        "P6",
        frozenset({"", "/properties/options", "/$defs/RequiredFieldOptions"}),
    ),
    "RequiredNestedConfig": ("P6", frozenset({"/$defs/NeedsKey"})),
    "BadDefaultConfig": ("P6", frozenset({_key("BadDefaultOptions", "limit")})),
    "BadOwnDefaultConfig": ("P6", frozenset({"/properties/limit"})),
    "ChangedDefaultConfig": ("P6", frozenset({""})),
    "ChangedNestedConfig": ("P6", frozenset({""})),
    "UnboundedConfig": (
        "P7",
        frozenset(
            _key("UnboundedOptions", name) for name in ("retries", "ratio", "maybe")
        ),
    ),
    "KebabAliasConfig": ("P8", frozenset({_key("KebabAliasOptions", "skip-dirs")})),
    "FoldCollisionConfig": (
        "P8",
        frozenset({_key("FoldCollisionOptions", "skip_dirs")}),
    ),
    "TrailingUnderscoreConfig": (
        "P8",
        frozenset({_key("TrailingUnderscoreOptions", "limit_")}),
    ),
    "KebabFirstChoiceConfig": (
        "P8",
        frozenset({_key("KebabFirstChoiceOptions", "ignore-unfixed")}),
    ),
    "ByNameAliasConfig": (
        "P8",
        frozenset({_key("ByNameAliasOptions", "skip_dirs")}),
    ),
    "SoftKeywordConfig": ("P8", frozenset({_key("SoftKeywordOptions", "type_")})),
}

#: Sections that break nothing.
PROPER = (
    "ProperConfig",
    "ProperTypedMapConfig",
    "ProperTypedExtrasConfig",
    "ReservedNamesConfig",
    "AliasChoicesConfig",
    "TaggedUnionConfig",
    "RenamedUnionConfig",
    "FreshIdConfig",
    "FreshPrivateConfig",
    "FreshNestedConfig",
    "FreshExcludedConfig",
)

#: Sections whose scanner classes are there for the checks of P1 alone.
DECLARATION_ONLY = frozenset({"GenericOptionsConfig", "NoNameConfig"})


@pytest.fixture(scope="module")
def models() -> Iterator[ModuleType]:
    """The fixtures module, loaded once by file path under a name of its own.

    The name is registered before the module runs, so the references the fixtures
    build (``<name>:<class>``) resolve like any manifest's.
    """
    spec = importlib.util.spec_from_file_location(FIXTURE_NAME, FIXTURE_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[FIXTURE_NAME] = module
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.modules.pop(FIXTURE_NAME, None)


def _loads(source: str, root: Any) -> Callable[[str, str], GeneratedModule | None]:
    """A ``load_module`` that answers every request with one generated module."""

    def load(dotted: str, root_class: str) -> GeneratedModule | None:
        return GeneratedModule(source, root)

    return load


def _sources(models: ModuleType, **overrides: Any) -> RouteSources:
    """Route sources that hold the stand-in pin, tool pin, license entry and
    operator sentence, each overridable."""
    fields: dict[str, Any] = {
        "pins": {"fixture-pin": models.pin()},
        "tool_pins": {"fixture-tool": "v1.2.3"},
        "license_versions": {"fixture-key": "1.2.3"},
        "load_module": _loads(models.generated_source(), models.GeneratedRoot),
        "operator_sentence": models.OPERATOR_SENTENCE,
    }
    fields.update(overrides)
    return RouteSources(**fields)


def _scenario(
    models: ModuleType,
    options: str = "OwnFieldOptions",
    *,
    route: Callable[..., Any] | None = None,
    pinned: bool = False,
    sources: dict[str, Any] | None = None,
    **fields: Any,
) -> tuple[Any, type, dict[str, Any]]:
    """A manifest with a route, the options class it is checked against, and the
    route sources to override. ``pinned`` gives its provisioning a tool pin."""
    build = route or models.route
    manifest = models.manifest(
        tool_config=build(**fields),
        provisioning=SimpleNamespace(tool_pins=(models.tool_pin(),) if pinned else ()),
    )
    return manifest, getattr(models, options), sources or {}


#: Routes that hold: each yields (manifest, options class, route source overrides).
PROPER_ROUTES = [
    pytest.param(lambda m: _scenario(m), id="ash route, version from a constant"),
    pytest.param(
        lambda m: _scenario(m, version="v1.2.3"), id="a leading v on the version"
    ),
    pytest.param(
        lambda m: _scenario(
            m, "BareOptions", no_options_reason="The tool takes no setting from ASH."
        ),
        id="bare options with a reason",
    ),
    pytest.param(
        lambda m: _scenario(m, pinned=True, version_source="toolpin:fixture-tool"),
        id="version from a tool pin",
    ),
    pytest.param(
        lambda m: _scenario(m, version_source="third_party_licenses:fixture-key"),
        id="version from a license entry",
    ),
    pytest.param(
        lambda m: _scenario(
            m, version_source="unpinned", unpinned_reason="Nothing pins this tool."
        ),
        id="unpinned, with a reason",
    ),
    pytest.param(
        lambda m: _scenario(m, "UpstreamOptions", route=m.upstream_route),
        id="upstream route",
    ),
]

#: Routes that each break one claim: the scenario, and the one pointer reported.
ROUTE_CONTROLS = [
    pytest.param(
        lambda m: (m.manifest(), m.OwnFieldOptions, {}),
        "/tool_config",
        id="no route",
    ),
    pytest.param(
        lambda m: _scenario(m, "BareOptions"),
        "/tool_config/no_options_reason",
        id="bare options and no reason",
    ),
    pytest.param(
        lambda m: _scenario(m, no_options_reason="The tool takes no setting."),
        "/tool_config/no_options_reason",
        id="own fields and a reason",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            pinned=True,
            version_source="toolpin:fixture-tool",
            version="1.2.4",
            read_at="owner/tool@v1.2.4",
        ),
        "/tool_config/version",
        id="version differs from its tool pin",
    ),
    pytest.param(
        lambda m: _scenario(m, read_at="owner/tool@v9.9.9"),
        "/tool_config/read_at",
        id="version absent from the tag read",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            pinned=True,
            version_source="toolpin:fixture-tool",
            read_at="owner/tool@v2.0.0",
        ),
        "/tool_config/read_at",
        id="tag read differs from the tool pin",
    ),
    pytest.param(
        lambda m: _scenario(m, version_source="unpinned"),
        "/tool_config/unpinned_reason",
        id="unpinned with no reason",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            pinned=True,
            version_source="unpinned",
            unpinned_reason="Nothing pins this tool.",
        ),
        "/tool_config/version_source",
        id="unpinned where provisioning names a tool pin",
    ),
    pytest.param(
        lambda m: _scenario(m, version_source=f"module:{m.__name__}:NO_SUCH_CONSTANT"),
        "/tool_config/version_source",
        id="module source naming a missing constant",
    ),
    pytest.param(
        lambda m: _scenario(m, version_source="toolpin:no-such-tool"),
        "/tool_config/version_source",
        id="tool pin that does not exist",
    ),
    pytest.param(
        lambda m: _scenario(m, version_source="somewhere"),
        "/tool_config/version_source",
        id="version source in no known form",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            version_source="third_party_licenses:fixture-key",
            sources={"license_versions": {"fixture-key": "2.0.0"}},
        ),
        "/tool_config/version",
        id="version differs from its license entry",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            version_source="third_party_licenses:fixture-key",
            sources={"license_versions": {}},
        ),
        "/tool_config/version_source",
        id="license entry that does not exist",
    ),
    pytest.param(
        lambda m: _scenario(m, version=""), "/tool_config/version", id="empty version"
    ),
    pytest.param(
        lambda m: _scenario(m, read_at="not a reference"),
        "/tool_config/read_at",
        id="malformed read_at",
    ),
    pytest.param(
        lambda m: _scenario(m, kind="other"),
        "/tool_config/kind",
        id="kind that is neither upstream nor ash",
    ),
    pytest.param(
        lambda m: _scenario(m, reason=""),
        "/tool_config/reason",
        id="ash route with no reason",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            "EmptyRootOptions",
            route=m.upstream_route,
            sources={"load_module": _loads(m.generated_source(), m.EmptyRoot)},
        ),
        "/tool_config/pin",
        id="upstream root class with no field",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            "UpstreamOptions",
            route=m.upstream_route,
            sources={
                "load_module": _loads(m.generated_source("b" * 64), m.GeneratedRoot)
            },
        ),
        "/tool_config/pin",
        id="header source hash differs from the pin",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            "UpstreamOptions",
            route=m.upstream_route,
            sources={
                "load_module": _loads(
                    m.generated_source(body_sha="d" * 64), m.GeneratedRoot
                )
            },
        ),
        "/tool_config/pin",
        id="body hash differs from its header",
    ),
    pytest.param(
        lambda m: _scenario(
            m,
            "UpstreamOptions",
            route=m.upstream_route,
            sources={"load_module": lambda dotted, root_class: None},
        ),
        "/tool_config/pin",
        id="generated module that does not exist",
    ),
    pytest.param(
        lambda m: _scenario(
            m, "UpstreamOptions", route=m.upstream_route, pin="no-such-pin"
        ),
        "/tool_config/pin",
        id="pin that does not exist",
    ),
    pytest.param(
        lambda m: _scenario(
            m, "UpstreamOptions", route=m.upstream_route, read_at="owner/other@v1.2.3"
        ),
        "/tool_config/read_at",
        id="upstream read_at differs from the pin",
    ),
    pytest.param(
        lambda m: _scenario(
            m, "UpstreamOptions", route=m.upstream_route, option="no_such_field"
        ),
        "/tool_config/option",
        id="upstream option that is no field",
    ),
    pytest.param(
        lambda m: _scenario(m, "UnconfinedOptions", route=m.upstream_route),
        "/tool_config/option",
        id="upstream option not confined to the operator",
    ),
]

#: A route's version, the tag its ``read_at`` names, and whether the version is
#: not the whole end of that tag, so that the tag is reported.
VERSION_TAGS = [
    pytest.param("1.2.3", "v1.2.3", False, id="v-prefix"),
    pytest.param("1.2.3", "tool-v1.2.3", False, id="monorepo-prefix"),
    pytest.param("1.2.3", "v1.2.3-rc1", True, id="release-candidate"),
    pytest.param("1.2.3", "v1.2.30", True, id="longer-patch-number"),
    pytest.param("1.2.3", "v11.2.3", True, id="longer-major-number"),
    pytest.param("2.0", "v12.0.1", True, id="inside-another-version"),
]


class TestRules:
    pytestmark = pytest.mark.unit

    def test_the_rule_table_names_p1_to_p10(self) -> None:
        assert list(RULES) == [f"P{number}" for number in range(1, 11)]
        assert all(sentence.strip() for sentence in RULES.values())

    def test_the_root_labels_cannot_be_a_manifest_name(self) -> None:
        for label in (ROOT_SCANNER, ROOT_WORKSPACE_SCANNER):
            assert label.startswith("(")
        assert {manifest.name for manifest in scanner_manifests()}.isdisjoint(
            {ROOT_SCANNER, ROOT_WORKSPACE_SCANNER}
        )

    def test_problems_sort_by_rule_number_then_path(self) -> None:
        rows = [
            Problem("P10", "/a", "t"),
            Problem("P2", "/b", "t"),
            Problem("P2", "/a", "t"),
        ]
        ordered = sorted(rows, key=Problem.sort_key)
        assert [(row.rule, row.path) for row in ordered] == [
            ("P2", "/a"),
            ("P2", "/b"),
            ("P10", "/a"),
        ]

    @pytest.mark.parametrize(
        ("check", "argument", "rule"),
        [
            (check_declared_class, 42, "P1"),
            (check_described, 42, "P5"),
            (check_typed, 42, "P4"),
            (check_bounded, 42, "P7"),
        ],
    )
    def test_a_check_that_cannot_run_comes_back_as_a_row_of_its_rule(
        self, check: Callable[[Any], list[Problem]], argument: Any, rule: str
    ) -> None:
        (row,) = check(argument)
        assert row.rule == rule
        assert row.text.startswith("the check could not run")


#: The top-level package of ASH, and the packages of its lowest layer, the only
#: ones the rule module may name (tests/unit/test_layer_dag_boundaries.py).
PACKAGE = "automated_security_helper"
CONTRACT_LAYER = frozenset({"base", "schemas", "plugin_manifests"})


def _packages_named(source: str, package: str = "schemas") -> set[str]:
    """The packages of ASH that a module of ``package`` names: in an import
    statement of any form, or in a dotted name inside a string (the form
    ``resolve_ref`` is given one in). The layer guard counts import statements
    only; a name put together at run time is not seen here either."""
    here = [PACKAGE, package]
    named: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            named.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = here[: len(here) - (node.level - 1)]
                module = ".".join([*base, *([node.module] if node.module else [])])
            else:
                module = node.module or ""
            named.add(module)
            if module == PACKAGE:
                named.update(f"{PACKAGE}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            named.update(re.findall(rf"{PACKAGE}\.\w+", node.value))
    packages: set[str] = set()
    for name in named:
        parts = name.split(".")
        if parts[0] == PACKAGE and len(parts) > 1:
            packages.add(parts[1])
    return packages


class TestLayering:
    pytestmark = pytest.mark.unit

    def test_the_rule_module_names_no_package_above_its_layer(self) -> None:
        source = Path(checker.__file__).read_text(encoding="utf-8")
        assert _packages_named(source) <= CONTRACT_LAYER

    def test_the_command_is_where_the_edges_to_the_layers_above_are(self) -> None:
        source = Path(command.__file__).read_text(encoding="utf-8")
        assert {"utils", "config", "plugin_manifests", "plugin_modules"} <= (
            _packages_named(source, "cli")
        )

    @pytest.mark.parametrize(
        ("source", "above"),
        [
            pytest.param(
                "import automated_security_helper.utils.terminal_text\n",
                "utils",
                id="an import",
            ),
            pytest.param(
                "from automated_security_helper.config import x\n",
                "config",
                id="a from-import",
            ),
            pytest.param(
                "from automated_security_helper import cli\n",
                "cli",
                id="a package imported by name",
            ),
            pytest.param("from ..core import x\n", "core", id="a relative import"),
            pytest.param(
                'resolve_ref("automated_security_helper.core.exceptions:E")\n',
                "core",
                id="a string given to resolve_ref",
            ),
            pytest.param(
                'name = f"automated_security_helper.plugin_modules.{x}"\n',
                "plugin_modules",
                id="a dotted name in an f-string",
            ),
        ],
    )
    def test_the_scan_finds_a_package_above_the_layer_however_it_is_named(
        self, source: str, above: str
    ) -> None:
        assert above in _packages_named(source)
        assert not _packages_named(source) <= CONTRACT_LAYER

    def test_the_scan_passes_a_module_that_names_only_the_contract_layer(self) -> None:
        source = (
            "from automated_security_helper.base.options import X\n"
            "from automated_security_helper.schemas import generate_schemas\n"
            "from . import sibling\n"
            'resolve_ref("automated_security_helper.plugin_manifests.tool_schemas:P")\n'
        )
        assert _packages_named(source) == CONTRACT_LAYER


class TestEachModelTripsOneRule:
    pytestmark = pytest.mark.unit

    @pytest.mark.parametrize("name", sorted(BROKEN))
    def test_a_broken_section_trips_its_rule_and_no_other(
        self, models: ModuleType, name: str
    ) -> None:
        rule, paths = BROKEN[name]
        rows = check_config_model(getattr(models, name))
        assert {row.rule for row in rows} == {rule}, rows
        assert {row.path for row in rows} == paths, rows
        assert len(rows) == len(paths), rows

    @pytest.mark.parametrize("name", PROPER)
    def test_a_proper_section_trips_nothing(
        self, models: ModuleType, name: str
    ) -> None:
        assert check_config_model(getattr(models, name)) == []

    def test_every_section_in_the_fixtures_is_covered(self, models: ModuleType) -> None:
        sections = {
            name
            for name, value in vars(models).items()
            if isinstance(value, type)
            and issubclass(value, ScannerPluginConfigBase)
            and value.__module__ == FIXTURE_NAME
            and name.endswith("Config")
        }
        assert sections == set(BROKEN) | set(PROPER) | DECLARATION_ONLY

    @pytest.mark.parametrize(
        "check", [check_generates, check_closed, check_defaulted, check_keys]
    )
    def test_each_rule_on_a_class_is_clean_for_the_proper_section(
        self, models: ModuleType, check: Callable[[Any], list[Problem]]
    ) -> None:
        assert check(models.ProperConfig) == []

    @pytest.mark.parametrize("check", [check_typed, check_described, check_bounded])
    def test_each_rule_on_a_schema_is_clean_for_the_proper_section(
        self, models: ModuleType, check: Callable[[Any], list[Problem]]
    ) -> None:
        assert check(models.ProperConfig.model_json_schema()) == []


class TestDeclared:
    pytestmark = pytest.mark.unit

    def test_a_scanner_that_declares_its_config_and_options_is_clean(
        self, models: ModuleType
    ) -> None:
        assert check_declared_class(models.ProperScanner) == []

    def test_a_scanner_with_no_config_class_is_reported(
        self, models: ModuleType
    ) -> None:
        (row,) = check_declared_class(models.UndeclaredScanner)
        assert (row.rule, row.path) == ("P1", "/config")

    def test_generic_options_are_the_missing_schema(self, models: ModuleType) -> None:
        (row,) = check_declared_class(models.GenericOptionsScanner)
        assert (row.rule, row.path) == ("P1", "/config/options")
        assert "generic ScannerOptionsBase" in row.text

    def test_a_config_with_no_name_default_is_reported(
        self, models: ModuleType
    ) -> None:
        (row,) = check_declared_class(models.NoNameScanner)
        assert (row.rule, row.path) == ("P1", "/config/name")

    def test_a_manifest_that_agrees_with_its_scanner_is_clean(
        self, models: ModuleType
    ) -> None:
        assert check_declared_manifest(models.manifest(), models.ProperScanner) == []

    def test_an_options_model_that_does_not_resolve_is_reported(
        self, models: ModuleType
    ) -> None:
        manifest = models.manifest(options_model="no_such_fixture_module:Missing")
        (row,) = check_declared_manifest(manifest, models.ProperScanner)
        assert (row.rule, row.path) == ("P1", "/options_model")
        assert "does not resolve" in row.text

    def test_an_options_model_that_is_no_model_is_reported(
        self, models: ModuleType
    ) -> None:
        manifest = models.manifest(options_model=f"{FIXTURE_NAME}:FIXTURE_TOOL_VERSION")
        (row,) = check_declared_manifest(manifest, models.ProperScanner)
        assert (row.rule, row.path) == ("P1", "/options_model")
        assert "is not a model class" in row.text

    def test_an_options_model_that_is_another_class_is_reported(
        self, models: ModuleType
    ) -> None:
        manifest = models.manifest(options_model=f"{FIXTURE_NAME}:OwnFieldOptions")
        (row,) = check_declared_manifest(manifest, models.ProperScanner)
        assert (row.rule, row.path) == ("P1", "/options_model")
        assert "config types options as" in row.text

    def test_an_entry_point_naming_another_class_is_reported(
        self, models: ModuleType
    ) -> None:
        other = SimpleNamespace(scanner=f"{FIXTURE_NAME}:UndeclaredScanner")
        manifest = models.manifest(entry_points=other)
        (row,) = check_declared_manifest(manifest, models.ProperScanner)
        assert (row.rule, row.path) == ("P1", "/entry_points/scanner")
        assert "the registered class is" in row.text

    def test_a_name_that_differs_from_the_name_default_is_reported(
        self, models: ModuleType
    ) -> None:
        manifest = models.manifest(name="other-name")
        (row,) = check_declared_manifest(manifest, models.ProperScanner)
        assert (row.rule, row.path) == ("P1", "/name")
        assert "name default" in row.text

    def test_a_manifest_that_no_registered_class_answers_to_is_reported(
        self, models: ModuleType
    ) -> None:
        (row,) = check_declared_manifest(models.manifest(), None)
        assert (row.rule, row.path) == ("P1", "/entry_points/scanner")
        assert "no plugin package registers" in row.text

    def test_the_missing_schema_control_trips_both_halves(
        self, models: ModuleType
    ) -> None:
        manifest = models.manifest(
            entry_points=SimpleNamespace(
                scanner=f"{FIXTURE_NAME}:GenericOptionsScanner"
            ),
            options_model="no_such_fixture_module:Missing",
        )
        rows = check_declared(models.GenericOptionsScanner, manifest)
        assert {(row.rule, row.path) for row in rows} == {
            ("P1", "/config/options"),
            ("P1", "/options_model"),
        }

    def test_a_scanner_with_no_manifest_is_reported_unless_none_is_expected(
        self, models: ModuleType
    ) -> None:
        (row,) = check_scanner(models.ProperScanner)
        assert (row.rule, row.path) == ("P1", "/entry_points/scanner")
        assert check_scanner(models.ProperScanner, require_manifest=False) == []

    def test_the_options_class_of_a_config_is_read_from_its_options_field(
        self, models: ModuleType
    ) -> None:
        assert options_model_of(models.ProperConfig) is models.ProperOptions
        assert options_model_of(models.OwnFieldOptions) is None

    def test_an_option_a_generic_base_declares_is_not_the_scanners_own(
        self, models: ModuleType
    ) -> None:
        assert own_option_fields(models.BareOptions) == []
        assert own_option_fields(models.OwnFieldOptions) == ["own_setting"]


class TestGenerates:
    pytestmark = pytest.mark.unit

    def test_a_section_with_a_schema_reports_nothing(self, models: ModuleType) -> None:
        assert check_generates(models.ProperConfig) == []

    def test_a_field_with_no_json_schema_is_reported_for_the_section_and_options(
        self, models: ModuleType
    ) -> None:
        rows = check_generates(models.CallableConfig)
        assert {row.path for row in rows} == {"", "/properties/options"}
        assert all("cannot be generated" in row.text for row in rows)


#: A schema with one property that is a union of two models, neither of which is a
#: class of the section it is checked against.
UNPROBED_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "arm": {"anyOf": [{"$ref": "#/$defs/Ghost"}, {"$ref": "#/$defs/Phantom"}]},
    },
    "$defs": {
        "Ghost": {
            "type": "object",
            "additionalProperties": False,
            "properties": {"ghost": {"type": "string"}},
        },
        "Phantom": {
            "type": "object",
            "additionalProperties": False,
            "properties": {"phantom": {"type": "string"}},
        },
    },
}


class TestClosed:
    pytestmark = pytest.mark.unit

    def test_a_nested_model_that_keeps_undeclared_keys_fails_both_halves(
        self, models: ModuleType
    ) -> None:
        (row,) = check_closed(models.OpenNestedConfig)
        assert row.path == "/$defs/OpenNested"
        assert "additionalProperties is true" in row.text
        assert "keeps it as an extra" in row.text

    def test_a_nested_model_that_drops_undeclared_keys_fails_both_halves(
        self, models: ModuleType
    ) -> None:
        (row,) = check_closed(models.DroppingNestedConfig)
        assert row.path == "/$defs/DroppingNested"
        assert "additionalProperties is absent" in row.text
        assert "drops it silently" in row.text

    def test_a_map_that_types_values_only_in_its_schema_is_reported(
        self, models: ModuleType
    ) -> None:
        (row,) = check_closed(models.WrongTypedMapConfig)
        assert row.path == _key("WrongTypedMapOptions", "wrong")
        assert "accepts values of the wrong type" in row.text

    @pytest.mark.parametrize(
        "name", ["ProperTypedMapConfig", "ProperTypedExtrasConfig"]
    )
    def test_a_typed_map_that_refuses_a_wrong_value_is_closed(
        self, models: ModuleType, name: str
    ) -> None:
        assert check_closed(getattr(models, name)) == []

    def test_a_node_the_tools_own_schema_leaves_open_can_be_listed(
        self, models: ModuleType
    ) -> None:
        rows = check_closed(models.OpenNestedConfig, open_nodes=["/$defs/OpenNested"])
        assert rows == []

    def test_a_section_that_does_not_construct_is_not_probed(
        self, models: ModuleType
    ) -> None:
        assert check_closed(models.RequiredFieldConfig) == []

    @pytest.mark.parametrize(
        ("name", "pointer", "error"),
        [
            ("KeyErrorNestedConfig", "/$defs/KeyErrorNested", "KeyError"),
            ("AttrErrorNestedConfig", "/$defs/AttrErrorNested", "AttributeError"),
            ("KeyErrorExtrasConfig", "/$defs/KeyErrorExtras", "KeyError"),
        ],
        ids=["key-error", "attribute-error", "typed-extras"],
    )
    def test_a_model_that_raises_instead_of_refusing_a_key_is_reported(
        self, models: ModuleType, name: str, pointer: str, error: str
    ) -> None:
        (row,) = check_closed(getattr(models, name))
        assert row.path == pointer
        assert error in row.text

    def test_each_arm_of_a_union_is_judged_on_its_own_model(
        self, models: ModuleType
    ) -> None:
        rows = {row.path: row.text for row in check_closed(models.UnionConfig)}
        assert list(rows) == ["/$defs/IgnoreArm"]
        assert "drops it silently" in rows["/$defs/IgnoreArm"]

    def test_a_tagged_union_of_closed_arms_is_clean(self, models: ModuleType) -> None:
        assert check_closed(models.TaggedUnionConfig) == []

    def test_an_arm_that_sets_its_own_schema_title_is_found_by_its_definition(
        self, models: ModuleType
    ) -> None:
        assert check_closed(models.RenamedUnionConfig) == []

    def test_a_titled_arm_is_judged_on_its_own_model(self, models: ModuleType) -> None:
        rows = {
            row.path: row.text for row in check_closed(models.RenamedOpenUnionConfig)
        }
        assert list(rows) == ["/$defs/RenamedOpenArm"]
        assert "drops it silently" in rows["/$defs/RenamedOpenArm"]

    def test_an_arm_with_no_model_is_reported_as_one_that_cannot_be_probed(
        self, models: ModuleType
    ) -> None:
        rows = check_closed(models.ProperConfig, UNPROBED_SCHEMA)
        assert {row.path for row in rows} == {"/$defs/Ghost", "/$defs/Phantom"}
        assert all("cannot be probed" in row.text for row in rows)


class TestSchemaRules:
    pytestmark = pytest.mark.unit

    def test_an_empty_property_schema_has_no_type(self) -> None:
        rows = check_typed({"type": "object", "properties": {"a": {}}})
        assert [(row.rule, row.path) for row in rows] == [("P4", "/properties/a")]

    def test_an_array_with_no_items_is_reported(self) -> None:
        schema = {"type": "object", "properties": {"a": {"type": "array"}}}
        (row,) = check_typed(schema)
        assert row.path == "/properties/a"
        assert "declares no items" in row.text

    def test_a_map_is_typed_by_a_value_schema_or_by_a_key_pattern(self) -> None:
        untyped = {
            "type": "object",
            "properties": {"a": {"type": "object", "additionalProperties": True}},
        }
        (row,) = check_typed(untyped)
        assert row.path == "/properties/a"
        assert "no typed value schema" in row.text
        by_pattern = {
            "type": "object",
            "properties": {
                "a": {
                    "type": "object",
                    "patternProperties": {"^E[0-9]+$": {"type": "string"}},
                }
            },
        }
        assert check_typed(by_pattern) == []

    def test_a_union_is_typed_when_each_arm_is(self) -> None:
        typed = {"anyOf": [{"type": "string"}, {"type": "null"}]}
        untyped = {"anyOf": [{"type": "string"}, {}]}
        schema = {"type": "object", "properties": {"a": typed, "b": untyped}}
        assert [row.path for row in check_typed(schema)] == ["/properties/b/anyOf/1"]

    def test_a_node_listed_as_open_is_not_read(self) -> None:
        schema = {"type": "object", "properties": {"a": {}}}
        assert check_typed(schema, open_nodes=["/properties/a"]) == []

    def test_a_property_with_no_or_a_blank_description_is_reported(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "a": {"type": "string"},
                "b": {"type": "string", "description": "  "},
                "c": {"type": "string", "description": "What it does."},
            },
        }
        assert [row.path for row in check_described(schema)] == [
            "/properties/a",
            "/properties/b",
        ]

    def test_a_number_needs_a_lower_bound_not_an_upper_one(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "a": {"type": "integer"},
                "b": {"type": "integer", "minimum": 0},
                "c": {"type": "number", "exclusiveMinimum": 0},
                "d": {"type": "integer", "maximum": 5},
                "e": {"type": "integer", "enum": [1, 2]},
                "f": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
                "g": {"anyOf": [{"type": "integer", "minimum": 1}, {"type": "null"}]},
            },
        }
        assert [row.path for row in check_bounded(schema)] == [
            "/properties/a",
            "/properties/d",
            "/properties/f",
        ]

    def test_a_definition_generated_from_a_tools_schema_is_exempt(self) -> None:
        schema = {
            "$defs": {
                "Generated": {
                    "type": "object",
                    "properties": {"x": {"type": "integer"}},
                },
                "Written": {
                    "type": "object",
                    "properties": {"y": {"type": "integer"}},
                },
            }
        }
        assert [row.path for row in check_bounded(schema)] == [
            "/$defs/Generated/properties/x",
            "/$defs/Written/properties/y",
        ]
        exempt = check_bounded(schema, generated=["/$defs/Generated"])
        assert [row.path for row in exempt] == ["/$defs/Written/properties/y"]


class TestDefaulted:
    pytestmark = pytest.mark.unit

    def test_a_section_that_does_not_construct_says_the_probe_is_skipped(
        self, models: ModuleType
    ) -> None:
        rows = {
            row.path: row.text for row in check_defaulted(models.RequiredFieldConfig)
        }
        assert "does not construct" in rows["/properties/options"]
        assert "skipped" not in rows["/properties/options"]
        assert "does not construct" in rows[""]
        assert "undeclared-key probe of P3" in rows[""]
        assert "so it is skipped" in rows[""]
        assert (
            "lists required properties (limit)" in rows["/$defs/RequiredFieldOptions"]
        )

    def test_a_required_key_of_a_nested_model_is_reported_at_the_model(
        self, models: ModuleType
    ) -> None:
        (row,) = check_defaulted(models.RequiredNestedConfig)
        assert row.path == "/$defs/NeedsKey"
        assert "lists required properties (token)" in row.text

    def test_a_default_that_fails_its_field_is_reported_at_its_key_in_the_options(
        self, models: ModuleType
    ) -> None:
        (row,) = check_defaulted(models.BadDefaultConfig)
        assert row.path == _key("BadDefaultOptions", "limit")
        assert "does not validate against its own field" in row.text

    def test_a_default_of_the_section_itself_that_fails_its_field_is_reported(
        self, models: ModuleType
    ) -> None:
        (row,) = check_defaulted(models.BadOwnDefaultConfig)
        assert row.path == "/properties/limit"
        assert "does not validate against its own field" in row.text

    def test_an_options_field_built_by_a_factory_does_not_change_the_defaults(
        self, models: ModuleType
    ) -> None:
        assert check_defaulted(models.FreshIdConfig) == []

    def test_a_private_attribute_new_for_each_instance_does_not_change_the_defaults(
        self, models: ModuleType
    ) -> None:
        assert check_defaulted(models.FreshPrivateConfig) == []

    def test_a_private_attribute_of_a_nested_model_does_not_change_the_defaults(
        self, models: ModuleType
    ) -> None:
        assert check_defaulted(models.FreshNestedConfig) == []

    def test_a_field_kept_out_of_the_dump_does_not_change_the_defaults(
        self, models: ModuleType
    ) -> None:
        assert check_defaulted(models.FreshExcludedConfig) == []

    def test_a_default_that_validation_writes_another_way_changes_the_defaults(
        self, models: ModuleType
    ) -> None:
        (row,) = check_defaulted(models.ChangedDefaultConfig)
        assert row.path == ""
        assert "the defaults change when dumped and validated again" in row.text

    def test_a_nested_default_that_validation_writes_another_way_changes_the_defaults(
        self, models: ModuleType
    ) -> None:
        (row,) = check_defaulted(models.ChangedNestedConfig)
        assert row.path == ""
        assert "the defaults change when dumped and validated again" in row.text

    def test_the_proper_section_and_its_typed_extras_round_trip(
        self, models: ModuleType
    ) -> None:
        assert check_defaulted(models.ProperConfig) == []
        assert check_defaulted(models.ProperTypedExtrasConfig) == []


#: ``keyword.softkwlist`` as Python 3.11 and as Python 3.12 define it: ``type`` is a
#: soft keyword from 3.12 on.
SOFT_KEYWORDS = {
    "3.11": ["_", "case", "match"],
    "3.12": ["_", "case", "match", "type"],
}


class TestKeys:
    pytestmark = pytest.mark.unit

    def test_each_key_problem_says_what_is_wrong(self, models: ModuleType) -> None:
        (kebab,) = check_keys(models.KebabAliasConfig)
        assert "not snake_case" in kebab.text
        (fold,) = check_keys(models.FoldCollisionConfig)
        assert "'skip_dirs', 'skipdirs'" in fold.text
        assert "differ only in" in fold.text
        (underscore,) = check_keys(models.TrailingUnderscoreConfig)
        assert "ends in an underscore" in underscore.text
        (by_name,) = check_keys(models.ByNameAliasConfig)
        assert "validates by name only" in by_name.text

    def test_the_first_alias_choice_is_the_published_key(
        self, models: ModuleType
    ) -> None:
        assert check_keys(models.AliasChoicesConfig) == []
        (row,) = check_keys(models.KebabFirstChoiceConfig)
        assert row.path == _key("KebabFirstChoiceOptions", "ignore-unfixed")

    def test_a_trailing_underscore_is_allowed_on_a_reserved_name_only(
        self, models: ModuleType
    ) -> None:
        assert check_keys(models.ReservedNamesConfig) == []
        (row,) = check_keys(models.TrailingUnderscoreConfig)
        assert row.path == _key("TrailingUnderscoreOptions", "limit_")

    def test_a_trailing_underscore_reads_the_same_on_every_python(
        self, models: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        read: dict[str, list[Problem]] = {}
        for version, soft in SOFT_KEYWORDS.items():
            monkeypatch.setattr(keyword, "softkwlist", soft)
            read[version] = check_keys(models.SoftKeywordConfig)
        assert read["3.11"] == read["3.12"]
        paths = [row.path for row in read["3.12"]]
        assert paths == [_key("SoftKeywordOptions", "type_")]

    def test_the_root_check_reads_the_keys_outside_the_plugin_sections(
        self, models: ModuleType
    ) -> None:
        assert check_root_keys(models.ProperRoot) == []
        (row,) = check_root_keys(models.KebabRoot)
        assert (row.rule, row.path) == ("P8", "/properties/mcp-resource-management")

    def test_a_plugin_segment_is_entered_only_when_the_root_check_is_told_to(
        self, models: ModuleType
    ) -> None:
        assert check_root_keys(models.SegmentedRoot) == []
        (row,) = check_root_keys(models.SegmentedRoot, plugin_segments=())
        assert row.path == "/$defs/KebabSegment/properties/cfn-lint"

    def test_a_planted_key_in_the_published_config_is_found(self) -> None:
        published = load_published()
        before = {row.path for row in check_root_keys(published)}
        planted = copy.deepcopy(published)
        planted["$defs"]["AshConfig"]["properties"]["planted-key"] = {
            "type": "string",
            "description": "A key planted to see that the root check reads it.",
        }
        after = {row.path for row in check_root_keys(planted)}
        assert after - before == {"/$defs/AshConfig/properties/planted-key"}
        assert before <= after

    def test_a_planted_key_in_the_workspace_config_is_found(self) -> None:
        published = load_published("AshWorkspaceConfig.json")
        before = {row.path for row in check_root_keys(published)}
        planted = copy.deepcopy(published)
        planted["properties"]["planted-key"] = {
            "type": "string",
            "description": "A key planted to see that the root check reads it.",
        }
        after = {row.path for row in check_root_keys(planted)}
        assert after - before == {"/properties/planted-key"}


#: Sections that wrap the reference to the config class: an optional section (an
#: anyOf with a null arm), and an allOf of one.
WRAPPED_SECTIONS = [
    pytest.param(
        {"anyOf": [{"$ref": "#/$defs/ProperConfig"}, {"type": "null"}]}, id="optional"
    ),
    pytest.param({"allOf": [{"$ref": "#/$defs/ProperConfig"}]}, id="single-all-of"),
]


class TestPublished:
    pytestmark = pytest.mark.unit

    def test_a_section_that_refers_to_the_config_class_is_clean(
        self, models: ModuleType
    ) -> None:
        published = models.published_schema()
        assert check_published(published, "fixture-scanner", models.ProperConfig) == []

    def test_the_target_may_carry_a_module_prefix(self, models: ModuleType) -> None:
        section = {"$ref": "#/$defs/some_module__ProperConfig", "description": "d"}
        published = models.published_schema({"fixture-scanner": section})
        assert check_published(published, "fixture-scanner", models.ProperConfig) == []

    def test_the_target_is_not_compared_when_no_class_is_given(
        self, models: ModuleType
    ) -> None:
        section = {"$ref": "#/$defs/Anything", "description": "d"}
        published = models.published_schema({"fixture-scanner": section})
        assert check_published(published, "fixture-scanner") == []

    @pytest.mark.parametrize("wrapped", WRAPPED_SECTIONS)
    def test_a_section_wrapped_around_the_reference_is_read_through(
        self, models: ModuleType, wrapped: dict[str, Any]
    ) -> None:
        section = {**wrapped, "description": "d"}
        published = models.published_schema({"fixture-scanner": section})
        assert check_published(published, "fixture-scanner", models.ProperConfig) == []

    def test_a_wrapped_reference_is_judged_by_the_definition_it_names(
        self, models: ModuleType
    ) -> None:
        section = {"allOf": [{"$ref": "#/$defs/OtherConfig"}], "description": "d"}
        published = models.published_schema({"fixture-scanner": section})
        (row,) = check_published(published, "fixture-scanner", models.ProperConfig)
        assert "not to the scanner's config class" in row.text

    def test_a_reference_to_a_definition_that_is_missing_is_reported(
        self, models: ModuleType
    ) -> None:
        section = {"$ref": "#/$defs/ProperConfig", "description": "d"}
        published = models.published_schema(
            {"fixture-scanner": section}, missing=["ProperConfig"]
        )
        (row,) = check_published(published, "fixture-scanner", models.ProperConfig)
        assert row.rule == "P9"
        assert row.path == "/$defs/ScannerConfigSegment/properties/fixture-scanner"
        assert "does not define" in row.text

    @pytest.mark.parametrize(
        ("section", "said"),
        [
            (None, "has no section for 'fixture-scanner'"),
            ({"$ref": "#/$defs/ProperConfig"}, "has no description"),
            (
                {"$ref": "#/$defs/ProperConfig", "description": " "},
                "has no description",
            ),
            ({"description": "d"}, "does not refer to a model"),
            (
                {"$ref": "#/$defs/OtherConfig", "description": "d"},
                "not to the scanner's config class",
            ),
        ],
        ids=[
            "missing section",
            "no description",
            "blank description",
            "no reference",
            "another class",
        ],
    )
    def test_each_fault_of_a_section_is_one_problem_at_the_section(
        self, models: ModuleType, section: dict[str, Any] | None, said: str
    ) -> None:
        sections = {} if section is None else {"fixture-scanner": section}
        published = models.published_schema(sections)
        (row,) = check_published(published, "fixture-scanner", models.ProperConfig)
        assert row.rule == "P9"
        assert row.path == "/$defs/ScannerConfigSegment/properties/fixture-scanner"
        assert said in row.text

    def test_a_schema_with_no_scanners_segment_is_reported_once(self) -> None:
        (row,) = check_published({}, "fixture-scanner")
        assert (row.rule, row.path) == ("P9", "")
        assert "no scanners segment" in row.text

    def test_the_committed_file_has_a_section_for_a_builtin_scanner(self) -> None:
        assert check_published(load_published(), "bandit") == []

    def test_the_published_control_is_the_committed_file_with_one_section_removed(
        self,
    ) -> None:
        published = copy.deepcopy(load_published())
        del published["$defs"]["ScannerConfigSegment"]["properties"]["bandit"]
        (row,) = check_published(published, "bandit")
        assert (row.rule, row.path) == (
            "P9",
            "/$defs/ScannerConfigSegment/properties/bandit",
        )


class TestRoute:
    pytestmark = pytest.mark.unit

    @pytest.mark.parametrize("build", PROPER_ROUTES)
    def test_a_route_whose_claims_hold_has_no_problem(
        self, models: ModuleType, build: Callable[[ModuleType], Any]
    ) -> None:
        manifest, options, overrides = build(models)
        sources = _sources(models, **overrides)
        assert check_route(manifest, options, sources=sources) == []

    @pytest.mark.parametrize(("build", "path"), ROUTE_CONTROLS)
    def test_a_route_that_breaks_one_claim_is_one_problem_at_that_claim(
        self, models: ModuleType, build: Callable[[ModuleType], Any], path: str
    ) -> None:
        manifest, options, overrides = build(models)
        sources = _sources(models, **overrides)
        rows = check_route(manifest, options, sources=sources)
        assert [(row.rule, row.path) for row in rows] == [("P10", path)], rows

    @pytest.mark.parametrize("kind", ["ash", "upstream"])
    @pytest.mark.parametrize(("version", "tag", "flagged"), VERSION_TAGS)
    def test_the_version_is_the_whole_end_of_the_tag(
        self, models: ModuleType, kind: str, version: str, tag: str, flagged: bool
    ) -> None:
        fields = {
            "version": version,
            "read_at": f"owner/tool@{tag}",
            "version_source": "unpinned",
            "unpinned_reason": "Nothing pins this tool.",
        }
        if kind == "ash":
            manifest, options, overrides = _scenario(models, **fields)
        else:
            manifest, options, _ = _scenario(
                models, "UpstreamOptions", route=models.upstream_route, **fields
            )
            overrides = {"pins": {"fixture-pin": models.pin(tag=tag)}}
        rows = check_route(manifest, options, sources=_sources(models, **overrides))
        expected = [("P10", "/tool_config/read_at")] if flagged else []
        assert [(row.rule, row.path) for row in rows] == expected, rows

    def test_a_manifest_with_no_tool_config_field_has_no_route(
        self, models: ModuleType
    ) -> None:
        manifest = SimpleNamespace(name="fixture-scanner")
        (row,) = check_route(manifest, models.OwnFieldOptions)
        assert (row.rule, row.path) == ("P10", "/tool_config")

    def test_the_header_of_a_generated_module_is_its_leading_comment_lines(
        self, models: ModuleType
    ) -> None:
        source = models.generated_source()
        fields, body = split_generated_module(source)
        assert fields["source sha256"] == models.pin().sha256
        assert body == models.GENERATED_BODY
        assert fields["body sha256"] == body_sha256(body)
        assert body_sha256(body) == hashlib.sha256(body.encode("utf-8")).hexdigest()

    def test_a_generated_module_with_crlf_line_ends_is_read_as_lf(
        self, models: ModuleType
    ) -> None:
        source = models.generated_source()
        assert split_generated_module(source.replace("\n", "\r\n")) == (
            split_generated_module(source)
        )

    def test_the_default_sources_read_this_installation(self) -> None:
        sources = RouteSources()
        versions = tool_versions()
        assert versions
        tool, version = next(iter(versions.items()))
        assert sources.tool_version(tool) == version
        assert sources.tool_version("no-such-tool") is None
        assert sources.pin("no-such-pin") is None

    def test_the_sources_above_the_rules_layer_are_empty_until_supplied(self) -> None:
        sources = RouteSources()
        assert THIRD_PARTY_LICENSES
        assert sources.license_version(next(iter(THIRD_PARTY_LICENSES))) is None
        assert sources.operator_only_sentence() == ""

    def test_the_command_supplies_the_license_versions_and_the_operator_sentence(
        self,
    ) -> None:
        sources = default_sources()
        assert THIRD_PARTY_LICENSES
        for key, entry in THIRD_PARTY_LICENSES.items():
            assert sources.license_version(key) == entry.version
        assert sources.license_version("no-such-key") is None
        assert sources.operator_only_sentence() == SET_BY_THE_OPERATOR

    def test_a_route_that_needs_the_operator_sentence_says_when_none_was_supplied(
        self, models: ModuleType
    ) -> None:
        manifest, _options, overrides = _scenario(
            models, "UpstreamOptions", route=models.upstream_route
        )
        sources = _sources(models, operator_sentence=None, **overrides)
        (row,) = check_route(manifest, models.UpstreamOptions, sources=sources)
        assert (row.rule, row.path) == ("P10", "/tool_config/option")
        assert "no operator-only sentence was supplied" in row.text


class TestScanner:
    pytestmark = pytest.mark.unit

    @staticmethod
    def _arguments(models: ModuleType) -> dict[str, Any]:
        return {
            "manifest": models.manifest(tool_config=models.route()),
            "published": models.published_schema(),
            "sources": _sources(models),
        }

    def test_a_proper_scanner_has_no_problem_under_any_rule(
        self, models: ModuleType
    ) -> None:
        given = self._arguments(models)
        rows = check_scanner(
            models.ProperScanner,
            given["manifest"],
            published=given["published"],
            sources=given["sources"],
        )
        assert rows == []

    @pytest.mark.parametrize(
        ("fault", "rule"),
        [
            pytest.param(
                lambda m: {"published": m.published_schema({})}, "P9", id="no section"
            ),
            pytest.param(
                lambda m: {
                    "manifest": m.manifest(tool_config=m.route(version="9.9.9"))
                },
                "P10",
                id="wrong route",
            ),
            pytest.param(
                lambda m: {
                    "manifest": m.manifest(
                        tool_config=m.route(),
                        options_model=f"{m.__name__}:OwnFieldOptions",
                    )
                },
                "P1",
                id="wrong options model",
            ),
        ],
    )
    def test_one_fault_trips_only_its_rule(
        self, models: ModuleType, fault: Callable[[ModuleType], Any], rule: str
    ) -> None:
        given = self._arguments(models)
        given.update(fault(models))
        rows = check_scanner(
            models.ProperScanner,
            given["manifest"],
            published=given["published"],
            sources=given["sources"],
        )
        assert rows
        assert {row.rule for row in rows} == {rule}


#: The source of a planted plugin package that fails to import, and the error it
#: fails with.
IMPORT_FAILURES = [
    pytest.param("raise AttributeError\n", "AttributeError", id="attribute-error"),
    pytest.param("raise SystemExit(3)\n", "SystemExit", id="system-exit"),
    pytest.param("raise ImportError\n", "ImportError", id="import-error"),
    pytest.param("raise RuntimeError\n", "RuntimeError", id="runtime-error"),
]


def _manifest_naming(name: str, entry: str) -> SimpleNamespace:
    """A manifest stand-in with a name and a scanner entry point."""
    return SimpleNamespace(name=name, entry_points=SimpleNamespace(scanner=entry))


@pytest.fixture
def registry_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[str, str], str]]:
    """Plant a package among the shipped plugin packages, for the registry check.

    The function takes the name of a package and the source of its ``__init__.py``
    and gives the dotted name the registry check imports it by. The package leaves
    ``sys.modules`` when the test ends.
    """
    planted: list[str] = []

    def plant(name: str, source: str) -> str:
        _plugin_package(tmp_path, name, source)
        importlib.invalidate_caches()
        planted.append(name)
        return f"{plugin_modules.__name__}.{name}"

    monkeypatch.setattr(
        plugin_modules, "__path__", [*plugin_modules.__path__, str(tmp_path)]
    )
    yield plant
    for name in planted:
        sys.modules.pop(f"{plugin_modules.__name__}.{name}", None)
        vars(plugin_modules).pop(name, None)


class TestEnumeration:
    pytestmark = pytest.mark.unit

    def test_every_manifest_has_a_registered_class(self) -> None:
        enumeration = enumerate_scanners()
        names = {subject.name for subject in enumeration.subjects}
        assert enumeration.failures == {}
        assert names == {manifest.name for manifest in scanner_manifests()}
        assert [subject.name for subject in enumeration.subjects] == sorted(names)
        for subject in enumeration.subjects:
            assert subject.scanner_class is not None, subject.name
            assert subject.manifest is not None, subject.name
        assert {"cdk-nag", "semgrep", "opengrep", "trivy-repo", "snyk-code"} <= names

    def test_a_manifest_that_no_class_registers_is_a_subject_of_its_own(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ghost = SimpleNamespace(
            name="ghost-scanner",
            entry_points=SimpleNamespace(scanner="no_such_module:Ghost"),
        )
        shipped = list(scanner_manifests())
        monkeypatch.setattr(
            "automated_security_helper.plugin_manifests.scanner_manifests",
            lambda: [*shipped, ghost],
        )
        subjects = {subject.name: subject for subject in enumerate_scanners().subjects}
        assert subjects["ghost-scanner"].scanner_class is None
        assert subjects["ghost-scanner"].manifest is ghost
        rows = check_scanner(None, ghost)
        assert ("P1", "/entry_points/scanner") in {(r.rule, r.path) for r in rows}

    def test_a_class_that_no_manifest_names_is_a_subject_of_its_own(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        kept = [m for m in scanner_manifests() if m.name != "bandit"]
        monkeypatch.setattr(
            "automated_security_helper.plugin_manifests.scanner_manifests",
            lambda: kept,
        )
        subjects = {subject.name: subject for subject in enumerate_scanners().subjects}
        subject = subjects["bandit"]
        assert subject.manifest is None
        assert subject.scanner_class is not None
        rows = check_scanner(subject.scanner_class, subject.manifest)
        assert ("P1", "/entry_points/scanner") in {(r.rule, r.path) for r in rows}

    @pytest.mark.parametrize(("source", "error"), IMPORT_FAILURES)
    def test_a_package_that_fails_to_import_is_a_row_that_names_it(
        self, registry_plugin: Callable[[str, str], str], source: str, error: str
    ) -> None:
        dotted = registry_plugin("ash_check_fixture_registry_a", source)
        findings = check_registry()
        (row,) = findings[dotted]
        assert (row.rule, row.path) == ("P1", "")
        assert dotted in row.text
        assert error in row.text
        assert {manifest.name for manifest in scanner_manifests()} <= set(findings)

    def test_a_package_that_imports_and_exports_no_scanners_is_skipped_quietly(
        self, registry_plugin: Callable[[str, str], str]
    ) -> None:
        dotted = registry_plugin("ash_check_fixture_registry_b", "VALUE = 1\n")
        enumeration = enumerate_scanners()
        assert dotted not in enumeration.failures
        assert enumeration.failures == {}

    def test_two_manifests_that_name_one_entry_point_each_get_a_row(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        twins = [
            _manifest_naming(name, "no_such_module:Twin")
            for name in ("twin-one", "twin-two")
        ]
        shipped = list(scanner_manifests())
        monkeypatch.setattr(
            "automated_security_helper.plugin_manifests.scanner_manifests",
            lambda: [*shipped, *twins],
        )
        enumeration = enumerate_scanners()
        subjects = {subject.name: subject for subject in enumeration.subjects}
        for name, other in (("twin-one", "twin-two"), ("twin-two", "twin-one")):
            assert subjects[name].manifest.name == name
            (row,) = enumeration.failures[name]
            assert (row.rule, row.path) == ("P1", "/entry_points/scanner")
            assert other in row.text

    def test_two_manifests_that_name_one_registered_class_are_both_subjects(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        shipped = list(scanner_manifests())
        bandit = next(manifest for manifest in shipped if manifest.name == "bandit")
        twin = _manifest_naming("bandit-twin", bandit.entry_points.scanner)
        monkeypatch.setattr(
            "automated_security_helper.plugin_manifests.scanner_manifests",
            lambda: [*shipped, twin],
        )
        enumeration = enumerate_scanners()
        subjects = {subject.name: subject for subject in enumeration.subjects}
        registered = subjects["bandit"].scanner_class
        assert registered is not None
        assert subjects["bandit"].manifest is bandit
        assert subjects["bandit-twin"].manifest is twin
        assert subjects["bandit-twin"].scanner_class is registered
        for name in ("bandit", "bandit-twin"):
            (row,) = enumeration.failures[name]
            assert (row.rule, row.path) == ("P1", "/entry_points/scanner")

    def test_the_registry_check_covers_every_scanner_and_both_roots(self) -> None:
        findings = check_registry()
        names = {manifest.name for manifest in scanner_manifests()}
        assert set(findings) == names | {ROOT_SCANNER, ROOT_WORKSPACE_SCANNER}
        for rows in findings.values():
            assert isinstance(rows, list)
            assert all(isinstance(row, Problem) for row in rows)
            assert {row.rule for row in rows} <= set(RULES)


FINDINGS = {
    "alpha-scanner": [Problem("P5", "/$defs/A/properties/limit", "has no description")],
    "beta-scanner": [],
}
LISTED = "alpha-scanner\tP5\t/$defs/A/properties/limit\tfix-limit"


def _write_baseline(path: Path, *lines: str) -> Path:
    """A baseline file with LF line ends on every platform."""
    path.write_text(
        "".join(f"{line}\n" for line in lines), encoding="utf-8", newline="\n"
    )
    return path


class TestBaseline:
    pytestmark = pytest.mark.unit

    def test_a_baseline_line_has_four_tab_separated_fields(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "baseline.tsv"
        path.write_text(
            "a\tP1\t/x\tfix-1\n\nb\tP9\t\tfix-2\n", encoding="utf-8", newline="\n"
        )
        assert read_baseline(path) == [
            BaselineLine("a", "P1", "/x", "fix-1"),
            BaselineLine("b", "P9", "", "fix-2"),
        ]

    def test_a_byte_order_mark_is_not_part_of_the_first_field(
        self, tmp_path: Path
    ) -> None:
        path = _write_baseline(tmp_path / "baseline.tsv", chr(0xFEFF) + LISTED)
        assert read_baseline(path) == [BaselineLine(*LISTED.split("\t"))]
        assert compare_baseline(FINDINGS, read_baseline(path)) == ([], [])

    @pytest.mark.parametrize(
        "line", ["a\tP1\t/x", "a\tP1\t/x\tfix\textra", "a\tP1\t/x\t", "\tP1\t/x\tfix"]
    )
    def test_a_line_that_is_not_four_fields_is_refused_with_its_number(
        self, tmp_path: Path, line: str
    ) -> None:
        path = _write_baseline(tmp_path / "baseline.tsv", "a\tP1\t/x\tfix", line)
        with pytest.raises(ValueError) as refusal:
            read_baseline(path)
        assert ":2:" in str(refusal.value)

    def test_the_comparison_names_the_new_problems_and_the_stale_lines(self) -> None:
        listed = BaselineLine("alpha-scanner", "P5", "/$defs/A/properties/limit", "f")
        gone = BaselineLine("beta-scanner", "P1", "/config", "g")
        new, stale = compare_baseline(FINDINGS, [listed, gone])
        assert new == []
        assert stale == [gone]
        new, stale = compare_baseline(FINDINGS, [])
        assert [(scanner, row.rule) for scanner, row in new] == [
            ("alpha-scanner", "P5")
        ]
        assert stale == []

    def test_a_problem_is_matched_by_scanner_rule_and_pointer_not_by_its_text(
        self,
    ) -> None:
        reworded = {"alpha-scanner": [Problem("P5", "/$defs/A/properties/limit", "x")]}
        new, stale = compare_baseline(reworded, [BaselineLine(*LISTED.split("\t"))])
        assert (new, stale) == ([], [])

    def test_a_line_is_matched_in_the_form_the_command_prints(self) -> None:
        raw = "/$defs/A/properties/caf" + chr(0xE9)
        findings = {"alpha-scanner": [Problem("P8", raw, "text")]}
        printed = BaselineLine("alpha-scanner", "P8", ascii(raw)[1:-1], "fix")
        assert compare_baseline(findings, [printed]) == ([], [])
        as_typed = BaselineLine("alpha-scanner", "P8", raw, "fix")
        new, stale = compare_baseline(findings, [as_typed])
        assert [row.path for _, row in new] == [raw]
        assert stale == [as_typed]


class TestCommand:
    pytestmark = pytest.mark.unit

    @pytest.fixture
    def fixed_registry(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(command, "check_registry", lambda: FINDINGS)

    @staticmethod
    def _registry_of(
        monkeypatch: pytest.MonkeyPatch, problem: Problem, scanner: str = "s"
    ) -> None:
        monkeypatch.setattr(command, "check_registry", lambda: {scanner: [problem]})

    def test_with_no_baseline_every_problem_is_printed_and_the_exit_is_one(
        self, fixed_registry: None, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main([]) == 1
        printed = capsys.readouterr()
        assert printed.out == (
            "alpha-scanner\tP5\t/$defs/A/properties/limit\thas no description\n"
        )
        assert "checked 2 scanner(s) or root surface(s): 1 problem(s)" in printed.err

    def test_with_nothing_to_print_the_exit_is_zero(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(command, "check_registry", lambda: {"a-scanner": []})
        assert main([]) == 0
        assert capsys.readouterr().out == ""

    def test_a_problem_the_baseline_lists_is_not_printed(
        self,
        fixed_registry: None,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        baseline = _write_baseline(tmp_path / "baseline.tsv", LISTED)
        assert main(["--baseline", str(baseline)]) == 0
        assert capsys.readouterr().out == ""

    def test_a_baseline_saved_with_a_byte_order_mark_still_lists_its_problem(
        self,
        fixed_registry: None,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        baseline = _write_baseline(tmp_path / "baseline.tsv", chr(0xFEFF) + LISTED)
        assert main(["--baseline", str(baseline)]) == 0
        assert capsys.readouterr().out == ""

    def test_a_problem_the_baseline_does_not_list_is_printed_as_new(
        self,
        fixed_registry: None,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        other = "alpha-scanner\tP5\t/$defs/A/properties/other\tfix-other"
        baseline = _write_baseline(tmp_path / "baseline.tsv", other)
        assert main(["--baseline", str(baseline)]) == 1
        lines = capsys.readouterr().out.splitlines()
        assert lines[0] == (
            "new\talpha-scanner\tP5\t/$defs/A/properties/limit\thas no description"
        )
        assert lines[1:] == ["stale\t" + other]

    def test_a_line_that_no_longer_occurs_is_printed_as_stale(
        self,
        fixed_registry: None,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        gone = "beta-scanner\tP1\t/config\tfix-config"
        baseline = _write_baseline(tmp_path / "baseline.tsv", LISTED, gone)
        assert main(["--baseline", str(baseline)]) == 1
        assert capsys.readouterr().out == "stale\t" + gone + "\n"

    def test_a_baseline_that_cannot_be_read_is_an_error_not_a_pass(
        self, fixed_registry: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        malformed = _write_baseline(tmp_path / "bad.tsv", "alpha-scanner\tP5")
        assert main(["--baseline", str(malformed)]) == 2
        printed = capsys.readouterr()
        assert printed.out == ""
        assert "expected scanner, rule, JSON pointer and fix id" in printed.err
        absent = tmp_path / "absent.tsv"
        assert main(["--baseline", str(absent)]) == 2
        assert capsys.readouterr().err.startswith("error:")

    def test_output_is_ascii(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        text = "caf" + chr(0xE9)
        self._registry_of(monkeypatch, Problem("P5", "/p", text))
        assert main([]) == 1
        printed = capsys.readouterr().out
        assert printed.isascii()
        assert ascii(text)[1:-1] in printed

    def test_a_control_character_is_shown_as_an_escape(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """An escape sequence for the terminal, a bell and a line break in the
        text of a problem come out as escapes, and one problem stays one line."""
        text = "a" + chr(0x1B) + "]52;c;x" + chr(0x07) + "b" + chr(0x0A) + "c"
        self._registry_of(monkeypatch, Problem("P5", "/p", text))
        assert main([]) == 1
        assert capsys.readouterr().out == "s\tP5\t/p\ta\\x1b]52;c;x\\x07b\\x0ac\n"

    def test_a_tab_in_a_field_stays_in_its_field(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The tabs between the fields are the only tabs of a line: one inside a
        pointer or a text is written as an escape, so a line has four fields."""
        pointer = "/$defs/A/properties/a\tb"
        self._registry_of(monkeypatch, Problem("P8", pointer, "one\ttwo"))
        assert main([]) == 1
        (line,) = capsys.readouterr().out.splitlines()
        assert line.split("\t") == [
            "s",
            "P8",
            "/$defs/A/properties/a\\x09b",
            "one\\x09two",
        ]

    @pytest.mark.parametrize(
        "key",
        [
            pytest.param("caf" + chr(0xE9), id="a letter with an accent"),
            pytest.param("x" + chr(0x2192) + "y", id="a character outside Latin-1"),
            pytest.param("a\tb", id="a tab"),
            pytest.param("a" + chr(0x1B) + "b", id="an escape"),
        ],
    )
    def test_a_line_copied_from_the_output_into_a_baseline_lists_its_problem(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        key: str,
    ) -> None:
        problem = Problem("P8", f"/$defs/A/properties/{key}", "has no description")
        self._registry_of(monkeypatch, problem)
        assert main([]) == 1
        (line,) = capsys.readouterr().out.splitlines()
        scanner, rule, pointer, _text = line.split("\t")
        assert pointer.isascii()
        copied = f"{scanner}\t{rule}\t{pointer}\tfix-key"
        baseline = _write_baseline(tmp_path / "baseline.tsv", copied)
        assert main(["--baseline", str(baseline)]) == 0
        assert capsys.readouterr().out == ""

    def test_a_stale_line_is_shown_as_the_other_lines_are(
        self,
        fixed_registry: None,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        gone = "beta-scanner\tP1\t/config\tfix" + chr(0x1B)
        baseline = _write_baseline(tmp_path / "baseline.tsv", LISTED, gone)
        assert main(["--baseline", str(baseline)]) == 1
        assert capsys.readouterr().out == "stale\t" + gone[:-1] + "\\x1b\n"

    def test_an_error_is_shown_on_one_line(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        def refuse(path: Path) -> list[BaselineLine]:
            raise ValueError("bad" + chr(0x1B) + chr(0x0A) + "line")

        monkeypatch.setattr(command, "read_baseline", refuse)
        assert main(["--baseline", "any.tsv"]) == 2
        assert capsys.readouterr().err == "error: bad\\x1b\\x0aline\n"

    def test_the_streams_are_left_as_they_were(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(command, "check_registry", lambda: {"a-scanner": []})
        streams = (sys.stdout, sys.stderr)
        before = [(stream.encoding, stream.errors) for stream in streams]
        assert main([]) == 0
        assert [(stream.encoding, stream.errors) for stream in streams] == before

    def test_a_directory_that_is_no_package_is_one_problem_without_importing_it(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        empty = tmp_path / "ash_check_fixture_no_package"
        empty.mkdir()
        assert main(["--path", str(empty)]) == 1
        (line,) = capsys.readouterr().out.splitlines()
        scanner, rule, pointer, text = line.split("\t")
        assert (scanner, rule, pointer) == ("ash_check_fixture_no_package", "P1", "")
        assert "not a plugin package" in text

    def test_the_help_lists_the_rules_and_both_modes(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(SystemExit) as stopped:
            main(["--help"])
        assert stopped.value.code == 0
        printed = capsys.readouterr().out
        assert "--path" in printed
        assert "--baseline" in printed
        assert all(rule in printed for rule in RULES)

    def test_a_usage_error_exits_with_two(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(SystemExit) as stopped:
            main(["--no-such-option"])
        assert stopped.value.code == 2
        assert "--no-such-option" in capsys.readouterr().err

    def test_run_as_a_script_it_goes_through_the_entry_point(self) -> None:
        """``python -m`` hands the command to ``run_module_app``, so an exception
        that escapes it is reported shown, not obeyed, as for every module of the
        CLI. The check over those modules accepts any call named ``main``, and this
        module defines one, so the route is pinned here by its name."""
        tree = ast.parse(Path(command.__file__).read_text(encoding="utf-8"))
        blocks = [
            node
            for node in tree.body
            if isinstance(node, ast.If)
            and "__name__" in ast.unparse(node.test)
            and "__main__" in ast.unparse(node.test)
        ]
        assert len(blocks) == 1
        called = {
            call.func.id
            for call in ast.walk(blocks[0])
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
        }
        assert "run_module_app" in called


class TestCheckThatCouldNotRun:
    pytestmark = pytest.mark.unit

    @pytest.fixture
    def registry(
        self, models: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> list[Problem]:
        """The rows of a scanner whose P3 check could not run: the registry check
        gives that scanner and nothing else."""

        def refuse(*arguments: Any, **keywords: Any) -> list[Problem]:
            raise RuntimeError("the probe broke")

        monkeypatch.setattr(checker, "_probe_rows", refuse)
        rows = check_closed(models.ProperConfig)
        monkeypatch.setattr(command, "check_registry", lambda: {"x-scanner": rows})
        return rows

    def test_the_row_is_not_at_the_pointer_of_a_problem_at_the_root(
        self, registry: list[Problem]
    ) -> None:
        (row,) = registry
        assert row.text.startswith("the check could not run")
        assert row.path != ""

    @pytest.mark.parametrize(
        ("check", "argument"),
        [
            (check_declared_class, 42),
            (check_described, 42),
            (check_typed, 42),
            (check_bounded, 42),
        ],
        ids=["p1", "p5", "p4", "p7"],
    )
    def test_no_check_puts_that_row_at_the_root(
        self, check: Callable[[Any], list[Problem]], argument: Any
    ) -> None:
        (row,) = check(argument)
        assert row.text.startswith("the check could not run")
        assert row.path != ""

    def test_the_comparison_counts_the_row_as_new_whatever_the_baseline_lists(
        self, registry: list[Problem]
    ) -> None:
        (row,) = registry
        listed = BaselineLine("x-scanner", row.rule, row.path, "fix")
        new, _stale = compare_baseline({"x-scanner": registry}, [listed])
        assert new == [("x-scanner", row)]

    def test_a_baseline_line_for_a_problem_at_the_root_does_not_hide_it(
        self,
        registry: list[Problem],
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        baseline = _write_baseline(tmp_path / "baseline.tsv", "x-scanner\tP3\t\tfix")
        assert main(["--baseline", str(baseline)]) == 1
        first = capsys.readouterr().out.splitlines()[0]
        assert first.startswith("new\tx-scanner\tP3\t")
        assert "the check could not run" in first

    def test_a_baseline_line_copied_from_the_row_does_not_hide_it(
        self,
        registry: list[Problem],
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        assert main([]) == 1
        (line,) = capsys.readouterr().out.splitlines()
        scanner, rule, pointer, _text = line.split("\t")
        copied = f"{scanner}\t{rule}\t{pointer}\tfix-key"
        baseline = _write_baseline(tmp_path / "baseline.tsv", copied)
        assert main(["--baseline", str(baseline)]) == 1
        first = capsys.readouterr().out.splitlines()[0]
        assert first.startswith("new\tx-scanner\tP3\t")

    def test_a_baseline_line_still_lists_a_problem_a_check_found_at_the_root(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        row = Problem("P3", "", "the schema leaves this object open")
        monkeypatch.setattr(command, "check_registry", lambda: {"x-scanner": [row]})
        baseline = _write_baseline(tmp_path / "baseline.tsv", "x-scanner\tP3\t\tfix")
        assert main(["--baseline", str(baseline)]) == 0
        assert capsys.readouterr().out == ""


#: A plugin package with one scanner: ``{description}`` is the description of the
#: one options field, left out to make the field a problem.
PLUGIN_PACKAGE = """\
from typing import Annotated, Literal

from pydantic import Field

from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)


class FixtureOptions(ScannerOptionsBase):
    limit: Annotated[int, Field(ge=1{description})] = 1


class FixtureConfig(ScannerPluginConfigBase):
    name: Annotated[
        Literal["pkg-scanner"], Field(description="The scanner's name.")
    ] = "pkg-scanner"
    enabled: Annotated[bool, Field(description="Whether it runs.")] = True
    options: Annotated[FixtureOptions, Field(description="Its options.")] = (
        FixtureOptions()
    )


class FixtureScanner(ScannerPluginBase[FixtureConfig]):
    pass


ASH_SCANNERS = [FixtureScanner]
"""
DESCRIBED = ', description="How many."'
LIMIT = "/$defs/FixtureOptions/properties/limit"


def _plugin_package(root: Path, name: str, source: str) -> Path:
    """A package directory ``name`` under ``root`` whose ``__init__.py`` is ``source``."""
    directory = root / name
    directory.mkdir()
    (directory / "__init__.py").write_text(source, encoding="utf-8", newline="\n")
    return directory


def _author_command(*arguments: str) -> subprocess.CompletedProcess[str]:
    """The author command in a child process that imports this checkout."""
    return subprocess.run(  # nosec B603 - fixed argv, the test's own interpreter
        [
            sys.executable,
            "-B",
            "-m",
            "automated_security_helper.cli.config_schema_check",
            *arguments,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=REPO_ROOT,
        env=checkout_env(),
        timeout=CHILD_TIMEOUT_SECONDS,
        check=False,
    )


#: A plugin package that exports two scanners under one name. ``{first}`` and
#: ``{second}`` are the descriptions of the one options field of each, left out to
#: make that field a problem.
TWIN_PACKAGE = """\
from typing import Annotated, Literal

from pydantic import Field

from automated_security_helper.base.options import ScannerOptionsBase
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)


class FirstOptions(ScannerOptionsBase):
    first: Annotated[int, Field(ge=1{first})] = 1


class SecondOptions(ScannerOptionsBase):
    second: Annotated[int, Field(ge=1{second})] = 1


class FirstConfig(ScannerPluginConfigBase):
    name: Annotated[
        Literal["twin-scanner"], Field(description="The scanner's name.")
    ] = "twin-scanner"
    enabled: Annotated[bool, Field(description="Whether it runs.")] = True
    options: Annotated[FirstOptions, Field(description="Its options.")] = (
        FirstOptions()
    )


class SecondConfig(ScannerPluginConfigBase):
    name: Annotated[
        Literal["twin-scanner"], Field(description="The scanner's name.")
    ] = "twin-scanner"
    enabled: Annotated[bool, Field(description="Whether it runs.")] = True
    options: Annotated[SecondOptions, Field(description="Its options.")] = (
        SecondOptions()
    )


class FirstScanner(ScannerPluginBase[FirstConfig]):
    pass


class SecondScanner(ScannerPluginBase[SecondConfig]):
    pass


ASH_SCANNERS = [FirstScanner, SecondScanner]
"""


@pytest.fixture
def planted(tmp_path: Path) -> Iterator[Callable[[str, str], Path]]:
    """Plant a plugin package in ``tmp_path``. Its module leaves ``sys.modules``
    when the test ends, so no later test finds it already imported."""
    names: list[str] = []

    def plant(name: str, source: str) -> Path:
        names.append(name)
        return _plugin_package(tmp_path, name, source)

    yield plant
    for name in names:
        sys.modules.pop(name, None)


class TestCheckPackage:
    pytestmark = pytest.mark.unit

    def test_two_classes_with_one_name_keep_the_rows_of_both(
        self, planted: Callable[[str, str], Path]
    ) -> None:
        source = TWIN_PACKAGE.format(first="", second="")
        findings = check_package(planted("ash_check_fixture_twin_a", source))
        assert set(findings) == {"twin-scanner"}
        rows = findings["twin-scanner"]
        found = {(row.rule, row.path) for row in rows}
        assert ("P5", "/$defs/FirstOptions/properties/first") in found
        assert ("P5", "/$defs/SecondOptions/properties/second") in found
        (repeated,) = (row for row in rows if row.rule == "P1")
        assert repeated.path == "/config/name"
        assert "twin-scanner" in repeated.text

    def test_two_clean_classes_with_one_name_are_one_row(
        self, planted: Callable[[str, str], Path]
    ) -> None:
        source = TWIN_PACKAGE.format(first=DESCRIBED, second=DESCRIBED)
        findings = check_package(planted("ash_check_fixture_twin_b", source))
        (row,) = findings["twin-scanner"]
        assert (row.rule, row.path) == ("P1", "/config/name")
        assert "twin-scanner" in row.text

    def test_a_module_of_that_name_loaded_from_elsewhere_is_reported(
        self,
        models: ModuleType,
        planted: Callable[[str, str], Path],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        name = "ash_check_fixture_shadowed"
        package = planted(name, PLUGIN_PACKAGE.format(description=DESCRIBED))
        elsewhere = tmp_path / "elsewhere" / name / "__init__.py"
        loaded = ModuleType(name)
        loaded.__file__ = str(elsewhere)
        loaded.ASH_SCANNERS = [models.ProperScanner]
        monkeypatch.setitem(sys.modules, name, loaded)
        findings = check_package(package)
        assert list(findings) == [name]
        (row,) = findings[name]
        assert (row.rule, row.path) == ("P1", "")
        assert str(package.resolve()) in row.text
        assert str(elsewhere) in row.text

    def test_a_package_loaded_through_another_init_file_is_still_checked(
        self,
        models: ModuleType,
        planted: Callable[[str, str], Path],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        name = "ash_check_fixture_compiled"
        package = planted(name, PLUGIN_PACKAGE.format(description=DESCRIBED))
        # The stable-ABI suffix where the interpreter loads one, else its own first
        # extension suffix (a Windows interpreter loads ``.pyd``, not ``.so``).
        suffixes = importlib.machinery.EXTENSION_SUFFIXES
        compiled = ".abi3.so" if ".abi3.so" in suffixes else suffixes[0]
        loaded = ModuleType(name)
        loaded.__file__ = str(package / f"__init__{compiled}")
        loaded.ASH_SCANNERS = [models.ProperScanner]
        monkeypatch.setitem(sys.modules, name, loaded)
        findings = check_package(package)
        assert not any(
            "already loaded" in row.text for rows in findings.values() for row in rows
        )
        assert findings == {models.SECTION_NAME: []}

    def test_a_module_loaded_from_another_file_of_the_directory_is_reported(
        self,
        models: ModuleType,
        planted: Callable[[str, str], Path],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        name = "ash_check_fixture_single_file"
        package = planted(name, PLUGIN_PACKAGE.format(description=DESCRIBED))
        single_file = package / f"{name}.py"
        loaded = ModuleType(name)
        loaded.__file__ = str(single_file)
        loaded.ASH_SCANNERS = [models.ProperScanner]
        monkeypatch.setitem(sys.modules, name, loaded)
        findings = check_package(package)
        assert list(findings) == [name]
        (row,) = findings[name]
        assert (row.rule, row.path) == ("P1", "")
        assert "already loaded" in row.text
        assert str(single_file) in row.text
        assert str(package.resolve()) in row.text


class TestPathInAChildProcess:
    pytestmark = pytest.mark.integration

    def test_an_undescribed_field_is_one_p5_line(self, tmp_path: Path) -> None:
        source = PLUGIN_PACKAGE.format(description="")
        package = _plugin_package(tmp_path, "ash_check_fixture_pkg_a", source)
        done = _author_command("--path", str(package))
        assert done.returncode == 1, done.stderr
        (line,) = done.stdout.splitlines()
        scanner, rule, pointer, text = line.split("\t")
        assert (scanner, rule, pointer) == ("pkg-scanner", "P5", LIMIT)
        assert "has no description" in text
        assert "1 problem(s)" in done.stderr

    def test_the_same_package_with_the_field_described_is_clean(
        self, tmp_path: Path
    ) -> None:
        source = PLUGIN_PACKAGE.format(description=DESCRIBED)
        package = _plugin_package(tmp_path, "ash_check_fixture_pkg_b", source)
        done = _author_command("--path", str(package))
        assert done.returncode == 0, done.stdout + done.stderr
        assert done.stdout == ""

    def test_a_package_that_fails_to_import_is_one_p1_line(
        self, tmp_path: Path
    ) -> None:
        source = 'raise RuntimeError("the package cannot be imported")\n'
        package = _plugin_package(tmp_path, "ash_check_fixture_pkg_c", source)
        done = _author_command("--path", str(package))
        assert done.returncode == 1, done.stderr
        (line,) = done.stdout.splitlines()
        scanner, rule, pointer, text = line.split("\t")
        assert (scanner, rule, pointer) == ("ash_check_fixture_pkg_c", "P1", "")
        assert text.startswith("importing ash_check_fixture_pkg_c failed")
        assert "the package cannot be imported" in text

    def test_a_package_that_exports_no_scanners_is_one_p1_line(
        self, tmp_path: Path
    ) -> None:
        package = _plugin_package(tmp_path, "ash_check_fixture_pkg_d", "VALUE = 1\n")
        done = _author_command("--path", str(package))
        assert done.returncode == 1, done.stderr
        (line,) = done.stdout.splitlines()
        assert line.split("\t")[:3] == ["ash_check_fixture_pkg_d", "P1", ""]
        assert "exports no ASH_SCANNERS" in line

    def test_a_baseline_that_lists_the_problem_suppresses_it(
        self, tmp_path: Path
    ) -> None:
        source = PLUGIN_PACKAGE.format(description="")
        package = _plugin_package(tmp_path, "ash_check_fixture_pkg_e", source)
        listed = f"pkg-scanner\tP5\t{LIMIT}\tfix-limit"
        baseline = _write_baseline(tmp_path / "baseline.tsv", listed)
        done = _author_command("--path", str(package), "--baseline", str(baseline))
        assert done.returncode == 0, done.stdout + done.stderr
        assert done.stdout == ""

    def test_a_problem_the_baseline_does_not_list_is_printed_as_new(
        self, tmp_path: Path
    ) -> None:
        source = PLUGIN_PACKAGE.format(description="")
        package = _plugin_package(tmp_path, "ash_check_fixture_pkg_f", source)
        baseline = _write_baseline(tmp_path / "baseline.tsv")
        done = _author_command("--path", str(package), "--baseline", str(baseline))
        assert done.returncode == 1, done.stderr
        (line,) = done.stdout.splitlines()
        assert line.split("\t")[:4] == ["new", "pkg-scanner", "P5", LIMIT]

    def test_a_listed_problem_that_no_longer_occurs_is_printed_as_stale(
        self, tmp_path: Path
    ) -> None:
        source = PLUGIN_PACKAGE.format(description=DESCRIBED)
        package = _plugin_package(tmp_path, "ash_check_fixture_pkg_g", source)
        gone = f"pkg-scanner\tP5\t{LIMIT}\tfix-limit"
        baseline = _write_baseline(tmp_path / "baseline.tsv", gone)
        done = _author_command("--path", str(package), "--baseline", str(baseline))
        assert done.returncode == 1, done.stderr
        assert done.stdout.splitlines() == ["stale\t" + gone]

    def test_a_key_outside_ascii_is_written_as_an_escape_and_a_copied_line_lists_it(
        self, tmp_path: Path
    ) -> None:
        key = "caf" + chr(0xE9)
        described = DESCRIBED + f', alias="{key}"'
        source = PLUGIN_PACKAGE.format(description=described)
        package = _plugin_package(tmp_path, "ash_check_fixture_pkg_h", source)
        first = _author_command("--path", str(package))
        assert first.returncode == 1, first.stderr
        assert first.stdout.isascii()
        rows = [line.split("\t") for line in first.stdout.splitlines()]
        pointer = "/$defs/FixtureOptions/properties/caf\\xe9"
        assert ["pkg-scanner", "P8", pointer] in [row[:3] for row in rows]
        copied = ["\t".join([*row[:3], "fix-key"]) for row in rows]
        baseline = _write_baseline(tmp_path / "baseline.tsv", *copied)
        second = _author_command("--path", str(package), "--baseline", str(baseline))
        assert second.returncode == 0, second.stdout + second.stderr
        assert second.stdout == ""
