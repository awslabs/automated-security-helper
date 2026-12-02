# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Bindings between the registers.

Several registers describe one fact from different sides: a scanner's operational
facets say how it reaches the image, the provisioning register pins the PyPI package an
alpha scanner installs, the image register records what the Dockerfile builds, the
download table records what each pinned asset links against, and the install-package
facets name hosts. Each register is checked on its own elsewhere. These rows check that
they agree with one another, and each comparison that could not fail has a planted
input beside it that makes it fail.

What is not checked: whether an image holds a scanner is not compared with the
provenance register, and the programs a scanner needs are not yet compared with the
system packages, which this unit declares and does not fill.

Every name the unit adds is read inside a test body, so the rows that need it fail one
by one where it does not exist.
"""

from __future__ import annotations

import dataclasses
import importlib
import inspect
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from unittest.mock import MagicMock

import pytest

from automated_security_helper.base import install_package_facets as ipf
from automated_security_helper.base import plugin_provisioning as prov
from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base.plugin_manifest import PluginTier
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core import enums
from automated_security_helper.plugin_manifests import alpha, scanner_manifests
from automated_security_helper.utils import tool_downloads as td
from automated_security_helper.utils.install_providers import INSTALL_PROVIDERS
from tests.utils.planted_host import plant_host
from tests.utils.python_bounds import derived_python_bound, pin_row, python_upper_bound
from tests.utils.scanner_enumeration import load_scanner_universe

pytestmark = pytest.mark.unit

# Rebuild models to resolve forward references, as the other construction tests do.
AshConfig.model_rebuild()

SCANNER_CLASSES, _REMAINING_LOAD_ERRORS = load_scanner_universe()

_ROOT = Path(__file__).resolve().parents[3]
_DOCKERFILE = (_ROOT / "Dockerfile").read_text(encoding="utf-8")


def _ir():
    return importlib.import_module("automated_security_helper.base.image_register")


def _facets_by_name() -> dict[str, opsf.ScannerOperationalFacets]:
    declared = (opsf.declared_operational_facets(cls) for cls in SCANNER_CLASSES)
    return {facets.scanner_name: facets for facets in declared if facets is not None}


def _class_named(name: str) -> type:
    return next(
        cls
        for cls in SCANNER_CLASSES
        if getattr(opsf.declared_operational_facets(cls), "scanner_name", None) == name
    )


@pytest.fixture(scope="module")
def _context(tmp_path_factory):
    root = tmp_path_factory.mktemp("registerbindings")
    ctx = MagicMock(spec=PluginContext)
    ctx.source_dir = root / "src"
    ctx.output_dir = root / "out"
    ctx.source_dir.mkdir()
    ctx.output_dir.mkdir()
    ctx.global_ignore_paths = []
    return ctx


# ---------------------------------------------------------------------------
# The build engine enum
# ---------------------------------------------------------------------------


def test_the_build_engine_enum_names_the_runner_and_buildah_beside_the_build_target() -> (
    None
):
    assert [member.name for member in enums.BuildEngine] == ["RUNNER", "BUILDAH"]
    assert enums.BuildEngine.RUNNER.value == "runner"
    assert enums.BuildEngine.BUILDAH.value == "buildah"
    assert issubclass(enums.BuildEngine, str)
    source = inspect.getsource(enums)
    assert (
        source.index("class BuildTarget")
        < source.index("class BuildEngine")
        < source.index("class RunMode")
    )


# ---------------------------------------------------------------------------
# PyPI pins and the alpha scanners that need one
# ---------------------------------------------------------------------------

#: The pin's ``runtime`` word for each scanner runtime that installs a PyPI package.
_PIN_RUNTIME = {
    opsf.RuntimeKind.UV_PYTHON: "uv-tool",
    opsf.RuntimeKind.PYPI_PACKAGE: "ash-environment",
}


def python_scanner_names(manifests, facets_by_name) -> list[str]:
    """The scanners the pin sweeps read: the ones in *manifests* (the alpha module's)
    whose tool is a PyPI distribution, whatever their tier.

    Promoting a scanner is a one-line tier edit in ``alpha.py``. Its manifest stays
    where it is and its pin stays, excluded from the alpha extra, so the tier is not
    read here: a promoted scanner is still swept, with exactly one pin. The admission
    gate (``test_alpha_extra_totality.py``) reads the same list the same way, so a
    state one file accepts the other accepts.
    """
    return sorted(
        manifest.name
        for manifest in manifests
        if manifest.name in facets_by_name
        and facets_by_name[manifest.name].runtime.kind in _PIN_RUNTIME
    )


_ALPHA_PYTHON = python_scanner_names(alpha.MANIFESTS, _facets_by_name())


def test_the_pin_sweep_covers_the_two_alpha_python_scanners() -> None:
    """A sweep over an empty or shrunken list would pass whatever the register held.
    The two are a floor, not an equality, as the admission gate's list is: admitting a
    Python scanner adds a name to the list, and promoting one keeps its name in it."""
    assert not _REMAINING_LOAD_ERRORS, _REMAINING_LOAD_ERRORS
    assert {"ferret-scan", "guarddog"} <= set(_ALPHA_PYTHON), _ALPHA_PYTHON


def _planted_scanner(kind: opsf.RuntimeKind) -> SimpleNamespace:
    """What the sweep reads of a scanner's facets: the kind of its runtime."""
    return SimpleNamespace(runtime=SimpleNamespace(kind=kind))


@pytest.mark.parametrize("tier", list(PluginTier), ids=lambda tier: tier.value)
def test_the_pin_sweep_list_does_not_depend_on_the_tier(tier: PluginTier) -> None:
    """Promoting a scanner is a tier edit that leaves its manifest in the alpha module
    and its pin in the register, excluded from the extra. The sweeps read the Python
    scanners that module declares at every tier, as the admission gate does, so a
    promoted scanner is still swept. A scanner whose tool is not a PyPI distribution,
    and one with no facets, are left out at every tier."""
    facets = {
        "planted-uv": _planted_scanner(opsf.RuntimeKind.UV_PYTHON),
        "planted-pypi": _planted_scanner(opsf.RuntimeKind.PYPI_PACKAGE),
        "planted-binary": _planted_scanner(opsf.RuntimeKind.PINNED_BINARY),
    }
    names = ("planted-uv", "planted-pypi", "planted-binary", "planted-bare")
    manifests = [SimpleNamespace(name=name, tier=tier) for name in names]

    assert python_scanner_names(manifests, facets) == ["planted-pypi", "planted-uv"]


@pytest.mark.parametrize("name", _ALPHA_PYTHON)
def test_an_alpha_python_scanner_has_exactly_one_pin_in_the_extra_or_excluded(
    name: str,
) -> None:
    pins = prov.provisioning_for(name).pypi_pins

    assert len(pins) == 1, name
    (pin,) = pins
    assert bool(pin.extra) != (pin.excluded is not None), (
        f"{name}: a pin is in the extra or excluded from it, not both and not neither"
    )
    assert pin.runtime == _PIN_RUNTIME[_facets_by_name()[name].runtime.kind]


def test_a_pin_belongs_to_an_alpha_python_scanner() -> None:
    pinned = sorted(
        scanner for scanner, block in prov.PROVISIONING.items() if block.pypi_pins
    )

    assert pinned == _ALPHA_PYTHON


@pytest.mark.parametrize("name", _ALPHA_PYTHON)
def test_a_pins_specifier_is_the_scanners_default_constraint(
    name: str, _context
) -> None:
    (pin,) = prov.provisioning_for(name).pypi_pins
    instance = _class_named(name)(context=_context)

    assert pin.specifier == instance._get_tool_version_constraint(), name


@pytest.mark.parametrize("name", _ALPHA_PYTHON)
def test_a_pins_with_requirements_are_the_scanners_with_dependencies(
    name: str, _context
) -> None:
    (pin,) = prov.provisioning_for(name).pypi_pins
    instance = _class_named(name)(context=_context)

    assert pin.with_requirements == tuple(instance._get_tool_with_dependencies() or ())


@pytest.mark.parametrize(
    ("text", "bound"),
    [
        ("python_version < '3.14'", "3.14"),
        (">=3.10,<3.14", "3.14"),
        (">=3.10,<3.15", "3.15"),
        (">=3.10", None),
        ("<=3.13", None),
        ("python_version >= '3.10'", None),
        ("", None),
        # Two upper bounds in one request are one bound, the smaller, compared as numbers.
        (">=3.10,<3.15,<3.14", "3.14"),
        ("<3.14,>=3.10,<3.15", "3.14"),
        ("<3.10,<3.9", "3.9"),
    ],
)
def test_the_python_bound_reader_has_controls_in_both_directions(
    text: str, bound: Optional[str]
) -> None:
    assert python_upper_bound(text) == bound


def test_the_derived_bound_is_the_one_the_installer_asks_uv_for() -> None:
    """The installer keeps the PIN rows that apply to the scanner's tool constraint and
    combines their requests. Two applicable rows are one bound, the smaller, and a row
    that no longer applies asks for nothing."""
    two_apply = opsf.RuntimeCompatFacet(
        rows=(pin_row(">=3.10,<3.15"), pin_row(">=3.10,<3.14", ">=2"))
    )
    one_stale = opsf.RuntimeCompatFacet(
        rows=(pin_row(">=3.10,<3.14"), pin_row(">=3.10,<3.11", "<2.5"))
    )
    only_stale = opsf.RuntimeCompatFacet(rows=(pin_row(">=3.10,<3.11", "<2.5"),))

    assert derived_python_bound(two_apply, "==2.6.1") == "3.14"
    assert derived_python_bound(one_stale, "==2.6.1") == "3.14"
    assert derived_python_bound(only_stale, "==2.6.1") is None
    assert derived_python_bound(opsf.RuntimeCompatFacet(rows=()), "==2.6.1") is None
    # The control: a constraint that names a range keeps every row, the safe side, so
    # the row above binds again.
    assert derived_python_bound(only_stale, ">=2.0,<3") == "3.11"


@pytest.mark.parametrize("name", _ALPHA_PYTHON)
def test_a_pins_python_bound_is_the_bound_the_installer_derives(
    name: str, _context
) -> None:
    (pin,) = prov.provisioning_for(name).pypi_pins
    facet = _facets_by_name()[name].runtime_compat
    constraint = _class_named(name)(context=_context)._get_tool_version_constraint()

    derived = derived_python_bound(facet, constraint)

    assert derived == python_upper_bound(pin.python_marker), name
    if facet.pin_request(opsf.RuntimeName.PYTHON, constraint) is None:
        assert pin.python_marker == "", name


@pytest.mark.parametrize("name", _ALPHA_PYTHON)
def test_a_pins_platform_marker_is_where_the_scanner_says_it_cannot_install(
    name: str, _context, monkeypatch: pytest.MonkeyPatch
) -> None:
    (pin,) = prov.provisioning_for(name).pypi_pins
    instance = _class_named(name)(context=_context)

    plant_host(monkeypatch, "linux")
    assert instance.unsupported_platform_reason() is None
    plant_host(monkeypatch, "windows")
    unsupported_on_windows = instance.unsupported_platform_reason() is not None

    assert bool(pin.platform_marker) == unsupported_on_windows, name
    if pin.platform_marker:
        assert pin.platform_marker == "sys_platform != 'win32'"


def pin_matches_the_license_entry(specifier: str, version: str) -> bool:
    """A uv-tool pin is ``==`` the version the license entry records, which is the
    upstream release tag, so it may carry the leading ``v`` the install does not."""
    return specifier == "==" + version.removeprefix("v")


@pytest.mark.parametrize(
    ("specifier", "version", "matches"),
    [
        ("==3.2.0", "v3.2.0", True),
        ("==3.2.0", "3.2.0", True),
        ("==3.2.1", "v3.2.0", False),
        (">=3.2.0", "v3.2.0", False),
        ("==3.2.0", "v3.2.00", False),
    ],
)
def test_the_license_version_comparison_has_controls_in_both_directions(
    specifier: str, version: str, matches: bool
) -> None:
    assert pin_matches_the_license_entry(specifier, version) is matches


def test_guarddogs_pin_is_the_version_its_license_entry_records() -> None:
    """Read only: the entry is the one the image installs license files for, and
    nothing here writes to it."""
    (pin,) = prov.provisioning_for("guarddog").pypi_pins
    entry = td.THIRD_PARTY_LICENSES["guarddog"]

    assert entry.distribution == pin.distribution
    assert pin_matches_the_license_entry(pin.specifier, entry.version), (
        pin.specifier,
        entry.version,
    )


# ---------------------------------------------------------------------------
# Every pinned tool has one way into the image
# ---------------------------------------------------------------------------


def image_path_problems(
    pinned: set[str], engine: set[str], released: set[str], provisioned: set[str]
) -> list[str]:
    """What is wrong with the way *pinned* tools reach the image: a tool with no path,
    a path for a tool that is not pinned, or two paths for one tool."""
    problems = []
    paths = {
        "an engine step": engine,
        "a release-asset scanner": released,
        "dependencies install": provisioned,
    }
    names = sorted(paths)
    for index, first in enumerate(names):
        for second in names[index + 1 :]:
            for tool in sorted(paths[first] & paths[second]):
                problems.append(f"{tool} is installed by {first} and by {second}")
    every = engine | released | provisioned
    for tool in sorted(pinned - every):
        problems.append(f"{tool} has no way into the image")
    for tool in sorted(every - pinned):
        problems.append(f"{tool} is not a pinned tool")
    return problems


def test_the_path_reader_has_controls_in_both_directions() -> None:
    assert image_path_problems({"a", "b", "c"}, {"a"}, {"b"}, {"c"}) == []
    assert image_path_problems({"a", "b"}, {"a"}, set(), set()) == [
        "b has no way into the image"
    ]
    assert image_path_problems({"a"}, {"a"}, {"a"}, set()) == [
        "a is installed by a release-asset scanner and by an engine step"
    ]
    assert image_path_problems({"a"}, {"a"}, {"z"}, set()) == ["z is not a pinned tool"]


def _released_tools() -> set[str]:
    return {
        facets.image.tool
        for facets in _facets_by_name().values()
        if facets.image.route is opsf.ImageRoute.RELEASE_ASSET
    }


def test_every_pinned_tool_reaches_the_image_one_way() -> None:
    ir = _ir()

    problems = image_path_problems(
        set(td.TOOL_VERSIONS),
        {step.tool for step in ir.ENGINE_IMAGE_STEPS},
        _released_tools(),
        set(ir.PROVISIONED_BY_DEPENDENCIES_INSTALL),
    )

    assert problems == []


def test_the_engine_steps_are_the_pins_no_scanner_owns() -> None:
    ir = _ir()

    assert {step.tool for step in ir.ENGINE_IMAGE_STEPS} == {
        pin.tool for pin in prov.ENGINE_TOOL_PINS
    }


def test_dependencies_install_provisions_the_pinned_binaries_of_its_scanners() -> None:
    expected = {
        facets.runtime.tool_versions_key
        for facets in _facets_by_name().values()
        if facets.image.route is opsf.ImageRoute.DEPENDENCIES_INSTALL
        and facets.runtime.kind is opsf.RuntimeKind.PINNED_BINARY
    }

    assert set(_ir().PROVISIONED_BY_DEPENDENCIES_INSTALL) == expected == {"opengrep"}


def test_a_hand_written_program_is_a_program_some_scanner_needs() -> None:
    needed = {
        program
        for facets in _facets_by_name().values()
        for program in facets.runtime.external_programs
    }

    assert set(_ir().HAND_WRITTEN_PROVIDES) <= needed


def test_a_family_builds_with_an_implemented_install_provider() -> None:
    for family in _ir().OS_FAMILIES:
        provider = INSTALL_PROVIDERS.get(family.package_manager)

        assert provider is not None and provider.implemented, family.name


# ---------------------------------------------------------------------------
# The alpha scanners the image loads
# ---------------------------------------------------------------------------


def _alpha_modules_in_the_dockerfile(text: str = _DOCKERFILE) -> list[set[str]]:
    copies = re.findall(
        r'^ARG ASH_ALPHA_PLUGIN_MODULES="([^"]*)"', text, flags=re.MULTILINE
    )
    return [{module for module in value.split(",") if module} for value in copies]


def test_the_alpha_module_list_reader_has_a_positive_and_a_negative_control() -> None:
    """The control runs through the reader itself, so a change to its pattern or to
    the way it splits a list is seen here."""
    planted = (
        'ARG ASH_ALPHA_PLUGIN_MODULES="a,b"\n'
        '# ARG ASH_ALPHA_PLUGIN_MODULES="c"\n'
        'ARG ASH_ALPHA_PLUGIN_MODULES="d,,e"\n'
        'ARG ASH_ALPHA_PLUGIN_MODULES=""\n'
        'ARG ASH_ALPHA_PLUGIN_MODULES_OTHER="f"\n'
        'RUN echo "ARG ASH_ALPHA_PLUGIN_MODULES=g"\n'
    )

    assert _alpha_modules_in_the_dockerfile(planted) == [
        {"a", "b"},
        {"d", "e"},
        set(),
    ]
    assert _alpha_modules_in_the_dockerfile("RUN true\n") == []
    assert _alpha_modules_in_the_dockerfile("") == []


def test_the_image_loads_the_alpha_modules_of_the_scanners_that_bring_a_tool() -> None:
    """The Dockerfile's own words: the modules listed are the alpha ones that bring
    tools of their own. A scanner whose tool is another scanner's, or is not in the
    image, is not listed."""
    routes = {name: facets.image.route for name, facets in _facets_by_name().items()}
    bring_a_tool = {opsf.ImageRoute.RELEASE_ASSET, opsf.ImageRoute.DEPENDENCIES_INSTALL}
    expected = {
        m.plugin_module
        for m in scanner_manifests()
        if m.tier is PluginTier.ALPHA and routes[m.name] in bring_a_tool
    }
    copies = _alpha_modules_in_the_dockerfile()

    assert len(expected) == 3, sorted(expected)
    assert copies, "the Dockerfile names no alpha plugin modules"
    for copy in copies:
        assert copy == expected


# ---------------------------------------------------------------------------
# One host match, two modules
# ---------------------------------------------------------------------------


def _shape(cls: type) -> list[tuple[str, object]]:
    return [(field.name, field.default) for field in dataclasses.fields(cls)]


def test_the_shape_reader_sees_a_planted_difference() -> None:
    @dataclasses.dataclass(frozen=True)
    class Fewer:
        ids: tuple = ()
        versions: tuple = ()

    assert _shape(Fewer) != _shape(ipf.HostMatch)
    assert _shape(ipf.HostMatch) == _shape(ipf.HostMatch)


def test_the_image_registers_host_match_has_the_shape_of_the_facets() -> None:
    ir = _ir()

    assert _shape(ir.HostMatch) == _shape(ipf.HostMatch)


@pytest.mark.parametrize(
    ("ids", "versions"),
    [
        (("debian",), ("12",)),
        (("alpine",), ("3.24",)),
        (("debian", "ubuntu"), ("12", "24.04")),
        (("opensuse-tumbleweed",), ()),
    ],
)
def test_the_image_registers_host_match_matches_the_hosts_the_facets_match(
    ids: tuple[str, ...], versions: tuple[str, ...]
) -> None:
    """The register cannot import the facets module, so the two matchers are held to
    one table of hosts instead."""
    ir = _ir()
    hosts = [
        ("debian", "12"),
        ("debian", "12.12"),
        ("debian", "1"),
        ("debian", "123"),
        ("debian", "13"),
        ("debian", ""),
        ("ubuntu", "24.04"),
        ("ubuntu", "24.04.1"),
        ("ubuntu", "24.045"),
        ("alpine", "3.24.4"),
        ("alpine", "3.240"),
        ("Alpine", "3.24"),
        ("opensuse-tumbleweed", "20261101"),
        ("opensuse-leap", "16.0"),
        ("", ""),
    ]
    local = ir.HostMatch(ids=ids, versions=versions)
    shared = ipf.HostMatch(ids=ids, versions=versions)

    for os_id, version_id in hosts:
        assert local.matches(os_id, version_id) is shared.matches(
            ipf.OsRelease(id=os_id, version_id=version_id)
        ), (ids, versions, os_id, version_id)


_BOTH_HOST_MATCHES = ["facets", "image register"]


def _host_match_of(which: str) -> type:
    """One copy of HostMatch: the facets module's or the image register's."""
    return {"facets": ipf.HostMatch, "image register": _ir().HostMatch}[which]


#: What both copies must refuse, and the words the refusal carries. A one-element tuple
#: written without its comma is a string: ``in`` then becomes a substring test, so a
#: row for ``ubuntu-core`` matched ubuntu 24.04, a row for ``opensuse-tumbleweed``
#: matched opensuse, and ``versions="3.24"`` made every prefix one character long, so
#: alpine 3.18 matched the prefix ``3``. ``arches`` is recorded and never matched, but a
#: string there reads as a run of one-character architectures, so it is held to the
#: same shape. A blank id is refused too, and so is no id at all: ``ids=("",)`` would
#: match every host whose id is blank, the ``("", "")`` row of the host table above,
#: and ``ids=()`` would match no host.
_REFUSED_HOST_MATCHES = {
    "ids as a string that holds another id": (
        {"ids": "ubuntu-core"},
        "tuple of strings",
    ),
    "ids as a string that holds a longer id": (
        {"ids": "opensuse-tumbleweed"},
        "tuple of strings",
    ),
    "versions as a string": (
        {"ids": ("alpine",), "versions": "3.24"},
        "tuple of strings",
    ),
    "ids as a list": ({"ids": ["ubuntu"]}, "tuple of strings"),
    "an id that is blank": ({"ids": ("",)}, "no id is blank"),
    "a blank id beside a real one": ({"ids": ("debian", " ")}, "no id is blank"),
    "no id at all": ({"ids": ()}, "at least one id"),
    "versions as a list": (
        {"ids": ("alpine",), "versions": ["3.24"]},
        "tuple of strings",
    ),
    "an id that is not a string": ({"ids": ("ubuntu", 24)}, "tuple of strings"),
    "a version prefix that is not a string": (
        {"ids": ("alpine",), "versions": (3.24,)},
        "tuple of strings",
    ),
    "a blank version prefix": (
        {"ids": ("alpine",), "versions": ("",)},
        "no blank version prefix",
    ),
    "a blank version prefix beside a real one": (
        {"ids": ("alpine",), "versions": ("3.24", " ")},
        "no blank version prefix",
    ),
    "arches as a string": (
        {"ids": ("debian",), "arches": "amd64"},
        "tuple of strings",
    ),
    "arches as a list": (
        {"ids": ("debian",), "arches": ["amd64"]},
        "tuple of strings",
    ),
    "an arch that is not a string": (
        {"ids": ("debian",), "arches": (64,)},
        "tuple of strings",
    ),
    "a blank arch": (
        {"ids": ("debian",), "arches": ("",)},
        "no blank architecture",
    ),
    "a blank arch beside a real one": (
        {"ids": ("debian",), "arches": ("amd64", " ")},
        "no blank architecture",
    ),
}


@pytest.mark.parametrize("which", _BOTH_HOST_MATCHES)
@pytest.mark.parametrize("case", sorted(_REFUSED_HOST_MATCHES))
def test_a_host_match_whose_ids_versions_or_arches_are_malformed_is_refused(
    which: str, case: str
) -> None:
    kwargs, words = _REFUSED_HOST_MATCHES[case]

    with pytest.raises(ValueError, match=words):
        _host_match_of(which)(**kwargs)


@pytest.mark.parametrize("which", _BOTH_HOST_MATCHES)
@pytest.mark.parametrize(
    "kwargs",
    [
        {"ids": ("ubuntu-core",)},
        {"ids": ("opensuse-tumbleweed",)},
        {"ids": ("alpine",), "versions": ("3.24",)},
        {"ids": ("rhel", "rocky"), "versions": ("9", "10")},
        {"ids": ("debian",), "versions": ("12",), "arches": ("amd64",)},
        {"ids": ("alpine",), "versions": ("3.24",), "arches": ("amd64", "arm64")},
    ],
)
def test_the_tuple_forms_of_those_host_matches_are_accepted(
    which: str, kwargs: dict
) -> None:
    """The control for the refusals above: the same ids, versions and arches, as
    tuples."""
    match = _host_match_of(which)(**kwargs)

    assert match.ids == kwargs["ids"]
    assert match.versions == kwargs.get("versions", ())
    assert match.arches == kwargs.get("arches", ())
