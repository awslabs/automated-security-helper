"""What each scanner adds to the support register, and how the platform hook reads it.

A scanner that cannot run on a platform used to say so by overriding
``unsupported_platform_reason``. The support register declares that now: a row whose
behavior is to skip the scanner, matched against the live host. The hook's default
answers with the reason of the first such row, and ``scanner_support_register`` is the
one function that gathers the rows a scanner declares and the rows derived from what it
already declares. These tests hold:

- the text a user reads on a Windows host is the text the two overrides returned, byte
  for byte, and no other scanner declines any system;
- the hook reads the system through the host reader and no scanner overrides it, while
  a scanner that still does is honored;
- a row declared on a scanner's platforms facet is read, and the derived rows are the
  ones the facets say: a missing build for each platform a tool has none for, the
  interpreter a pin asks uv for, a launch-time shim;
- GuardDog says which sandbox confined its scans, through ``support_facts``;
- importing the facets module and the scanner base loads neither the register nor the
  host reader: a decision reads them, a command line does not.

Every host is planted: no test reads the machine it runs on.
"""

from __future__ import annotations

import ast
import functools
import inspect
import json
import platform
import subprocess  # nosec B404 - fixed argv, sys.executable, no shell
import sys
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.base import support_register as sr
from automated_security_helper.base.scanner_plugin import ScannerPluginBase
from automated_security_helper.utils import host_facts
from tests.utils.helpers import importing_this_checkout
from tests.utils.scanner_enumeration import load_scanner_universe
from tests.utils.support_gaps import (
    UNALLOWED_GAP,
    all_platforms_but,
    gap_platform,
    pinned_binaries,
    unallowed_gap_rows,
)

pytestmark = pytest.mark.unit

SYSTEMS = ("linux", "darwin", "windows")
SYSTEM_NAME = {"linux": "Linux", "darwin": "Darwin", "windows": "Windows"}

#: The text each scanner's own override returned on Windows before the hook read rows,
#: byte for byte. Nothing else in the tests derives these from the register.
SKIP_TEXT = {
    "semgrep": "semgrep publishes no Windows build",
    "guarddog": (
        "GuardDog 3.2.0 cannot be installed on Windows: its dependency nono-py "
        "publishes no Windows build and does not compile there"
    ),
}


# ---------------------------------------------------------------------------
# The scanners, the host and the stand-ins the tests plant
# ---------------------------------------------------------------------------


@functools.cache
def _universe() -> tuple[type, ...]:
    """The scanner classes ASH ships, loaded once for every test that reads them."""
    classes, _errors = load_scanner_universe()
    return tuple(classes)


def _facets(cls: type) -> opsf.ScannerOperationalFacets:
    return vars(cls)[opsf.OPERATIONAL_FACETS_ATTR]


def _class_named(name: str) -> type:
    (found,) = (cls for cls in _universe() if _facets(cls).scanner_name == name)
    return found


def _named(name: str) -> Any:
    """What the default hook needs of a scanner instance: the name of its config."""
    return types.SimpleNamespace(config=types.SimpleNamespace(name=name))


def _reading(os_token: str) -> host_facts.HostReading:
    """A reading of a supported host of ``os_token``, every other fact as such a host has it."""
    on_linux = os_token == "linux"
    return host_facts.HostReading(
        os=os_token,
        host_os=os_token,
        os_release="unknown",
        arch="amd64",
        translation="native",
        cpu_level="full",
        polars_runtime="runtime-32",
        libc="glibc" if on_linux else "n/a",
        python_in_range="yes",
        python_build="standard",
        install_channel="uv-tool",
        wsl="no" if on_linux else "n/a",
        express_available="yes",
    )


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> Callable[[str], None]:
    """Plant the system the next hook call sees.

    The host reader answers with a reading of that system, and ``platform.system``
    says the same, so the assertions hold for the overrides that read the platform
    module and for the default that reads the host reader.
    """

    def plant(os_token: str) -> None:
        reading = _reading(os_token)
        monkeypatch.setattr(host_facts, "read_host_facts", lambda *a, **k: reading)
        monkeypatch.setattr(platform, "system", lambda: SYSTEM_NAME[os_token])

    return plant


def _facets_like(
    cls: type,
    name: str,
    *,
    runtime_compat: opsf.RuntimeCompatFacet | None = None,
    **platforms: Any,
) -> opsf.ScannerOperationalFacets:
    """A copy of ``cls``'s register row under another name, with its platforms row or
    its runtime-compat rows changed."""
    base = _facets(cls)
    fields = {key: getattr(base, key) for key in type(base).model_fields}
    fields["scanner_name"] = name
    if platforms:
        fields["platforms"] = opsf.PlatformsFacet(
            **{
                "provisionable": base.platforms.provisionable,
                "note": base.platforms.note,
                **platforms,
            }
        )
    if runtime_compat is not None:
        fields["runtime_compat"] = runtime_compat
    return opsf.ScannerOperationalFacets(**fields)


def _stand_in(facets: opsf.ScannerOperationalFacets) -> type:
    """A class that carries ``facets`` and the shipped hook, with no scanner behind it."""
    return type(
        "StandIn",
        (),
        {
            opsf.OPERATIONAL_FACETS_ATTR: facets,
            "config": types.SimpleNamespace(name=facets.scanner_name),
            "unsupported_platform_reason": ScannerPluginBase.unsupported_platform_reason,
        },
    )


def _skip_row(name: str, os_token: str = "darwin", **changes: Any) -> sr.SupportRow:
    """A valid row that skips scanner ``name`` on ``os_token``, for a test to change."""
    fields: dict[str, Any] = {
        "id": f"scanner.{name}.{os_token}",
        "scope": name,
        "dimension": "os",
        "match": sr.Match(os=(os_token,)),
        "level": sr.SupportLevel.UNSUPPORTED,
        "behavior": sr.Behavior.SKIPS_SCANNER,
        "notify": sr.Notify.DECISION,
        "reason": f"{name} publishes no build for this system.",
        "cell": f"no {name} build",
        "paths": ("container-image",),
    }
    return sr.SupportRow(**{**fields, **changes})


def test_the_universe_is_whole() -> None:
    """A walk over a shrunken list would pass whatever the register held."""
    names = {_facets(cls).scanner_name for cls in _universe()}
    assert {
        "semgrep",
        "guarddog",
        "checkov",
        "trivy",
        "trivy-repo",
        "grype",
        "hadolint",
        "opengrep",
    } <= names
    assert len(names) == len(_universe()) >= 20


# ---------------------------------------------------------------------------
# The hook says what the overrides said
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("os_token", SYSTEMS)
@pytest.mark.parametrize("name", sorted(SKIP_TEXT))
def test_the_hook_keeps_the_text_each_scanner_gave_for_each_system(
    host: Callable[[str], None], name: str, os_token: str
) -> None:
    host(os_token)
    reason = _class_named(name).unsupported_platform_reason(_named(name))  # type: ignore[attr-defined]
    assert reason == (SKIP_TEXT[name] if os_token == "windows" else None)


@pytest.mark.parametrize("os_token", SYSTEMS)
def test_no_other_builtin_scanner_declines_a_system(
    host: Callable[[str], None], os_token: str
) -> None:
    host(os_token)
    declined = {}
    for cls in _universe():
        name = _facets(cls).scanner_name
        if name in SKIP_TEXT:
            continue
        reason = cls.unsupported_platform_reason(_named(name))  # type: ignore[attr-defined]
        if reason is not None:
            declined[name] = reason
    assert declined == {}


def test_the_hook_reads_the_system_from_the_host_reader_and_not_from_platform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    semgrep = _class_named("semgrep")
    monkeypatch.setattr(
        host_facts, "read_host_facts", lambda *a, **k: _reading("windows")
    )
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert (
        semgrep.unsupported_platform_reason(_named("semgrep")) == SKIP_TEXT["semgrep"]  # type: ignore[attr-defined]
    )
    monkeypatch.setattr(
        host_facts, "read_host_facts", lambda *a, **k: _reading("linux")
    )
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    assert semgrep.unsupported_platform_reason(_named("semgrep")) is None  # type: ignore[attr-defined]


def test_a_host_the_reader_could_not_read_declines_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A row never matches ``unknown``, so a failed read raises nothing."""
    unread = host_facts.HostReading(
        **{**_reading("linux").__dict__, "os": "unknown", "host_os": "unknown"}
    )
    monkeypatch.setattr(host_facts, "read_host_facts", lambda *a, **k: unread)
    for name in SKIP_TEXT:
        assert _class_named(name).unsupported_platform_reason(_named(name)) is None  # type: ignore[attr-defined]


def test_a_register_that_fails_to_read_declines_nothing(
    host: Callable[[str], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detection never stops a scan: an error in the read is a scanner that runs."""
    host("windows")

    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("the host reader broke")

    monkeypatch.setattr(host_facts, "read_host_facts", broken)
    assert (
        _class_named("semgrep").unsupported_platform_reason(_named("semgrep")) is None
    )  # type: ignore[attr-defined]


def test_a_probe_that_names_no_scanner_declines_nothing(
    host: Callable[[str], None],
) -> None:
    host("windows")
    assert ScannerPluginBase.unsupported_platform_reason(object()) is None  # type: ignore[arg-type]
    assert (
        ScannerPluginBase.unsupported_platform_reason(_named("no-such-scanner")) is None
    )  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# No builtin scanner overrides the hook; one that does is still honored
# ---------------------------------------------------------------------------


def hook_definitions(source: str) -> list[str]:
    """Every class of ``source`` that defines or assigns the platform hook, as
    ``Class.name``."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.ClassDef):
            continue
        for item in node.body:
            if (
                isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name == "unsupported_platform_reason"
            ):
                found.append(f"{node.name}.{item.name}")
            targets = (
                item.targets
                if isinstance(item, ast.Assign)
                else [item.target]
                if isinstance(item, ast.AnnAssign)
                else []
            )
            found.extend(
                f"{node.name}.{target.id}"
                for target in targets
                if isinstance(target, ast.Name)
                and target.id == "unsupported_platform_reason"
            )
    return sorted(found)


def _scanner_sources() -> dict[str, str]:
    """The source of every module that defines a builtin scanner or one of its bases
    below ``ScannerPluginBase``, by file."""
    files: dict[str, str] = {}
    for cls in _universe():
        for klass in cls.__mro__:
            if klass is ScannerPluginBase or not issubclass(klass, ScannerPluginBase):
                continue
            path = inspect.getsourcefile(klass)
            assert path is not None, klass
            files[path] = Path(path).read_text(encoding="utf-8")
    return files


def test_no_builtin_scanner_overrides_the_platform_hook() -> None:
    base = ScannerPluginBase.unsupported_platform_reason
    overriding = sorted(
        _facets(cls).scanner_name
        for cls in _universe()
        if cls.unsupported_platform_reason is not base  # type: ignore[attr-defined]
    )
    assert overriding == []


#: The one definition that belongs in the tree: the default every scanner inherits.
_BASE_DEFINITION = "ScannerPluginBase.unsupported_platform_reason"


def test_no_builtin_scanner_module_defines_the_platform_hook() -> None:
    """Scanner classes live beside the base in its own module, so that module is read
    too, and only the base's own default is let through."""
    sources = _scanner_sources()
    assert len(sources) >= 20, "the walk saw too few modules to mean anything"
    found = {Path(path).name: hook_definitions(text) for path, text in sources.items()}
    assert any(_BASE_DEFINITION in names for names in found.values()), (
        "the walk never reached the base's own definition, so letting it through "
        "proves nothing"
    )
    defined = {
        name: others
        for name, names in found.items()
        if (others := [item for item in names if item != _BASE_DEFINITION])
    }
    assert defined == {}


def test_the_source_check_flags_an_override_planted_in_a_copied_builtin_module(
    tmp_path: Path,
) -> None:
    """The clean module and its copy differ by the plant alone."""
    clean = Path(inspect.getsourcefile(_class_named("checkov")) or "").read_text(
        encoding="utf-8"
    )
    assert hook_definitions(clean) == [], "checkov never overrode the hook"
    method = next(
        item
        for node in ast.parse(clean).body
        if isinstance(node, ast.ClassDef)
        for item in node.body
        if isinstance(item, ast.FunctionDef)
    )
    first_line = min([method.lineno, *(d.lineno for d in method.decorator_list)])
    plant = (
        "    def unsupported_platform_reason(self) -> str | None:\n"
        '        return "planted: no build here"\n\n'
    )
    lines = clean.splitlines(keepends=True)
    copy = tmp_path / "checkov_copy.py"
    copy.write_text(
        "".join([*lines[: first_line - 1], plant, *lines[first_line - 1 :]]),
        encoding="utf-8",
    )
    found = hook_definitions(copy.read_text(encoding="utf-8"))
    assert len(found) == 1 and found[0].endswith(".unsupported_platform_reason")


def test_a_third_party_override_is_still_honored(host: Callable[[str], None]) -> None:
    class Declines(_class_named("bandit")):  # type: ignore[misc]
        def unsupported_platform_reason(self) -> str | None:
            return "planted: this plugin says no"

    host("linux")
    assert Declines.unsupported_platform_reason is not (
        ScannerPluginBase.unsupported_platform_reason
    )
    # Linux has no register row for it, and the plugin's own answer still wins.
    assert (
        Declines.unsupported_platform_reason(object())  # type: ignore[call-arg]
        == "planted: this plugin says no"
    )


# ---------------------------------------------------------------------------
# A row declared on a scanner's platforms facet
# ---------------------------------------------------------------------------


def test_a_platforms_row_declares_no_support_rows_by_default() -> None:
    row = opsf.PlatformsFacet(provisionable=(), note="downloads nothing")
    assert row.support == ()


def test_the_support_field_takes_register_rows_and_nothing_else() -> None:
    row = _skip_row("planted-scanner")
    kept = opsf.PlatformsFacet(provisionable=(), note="a note", support=(row,))
    assert kept.support == (row,)
    with pytest.raises(ValueError, match="SupportRow"):
        opsf.PlatformsFacet(provisionable=(), note="a note", support=("a string",))


def test_a_row_of_another_scanner_is_refused_on_a_scanners_support_field() -> None:
    bandit = _class_named("bandit")
    name = "planted-scanner"
    # The control: a row of this scanner, with an id under its own name, is accepted.
    assert _facets_like(bandit, name, support=(_skip_row(name),)).scanner_name == name
    with pytest.raises(ValueError, match="scope"):
        _facets_like(bandit, name, support=(_skip_row("another-scanner"),))
    with pytest.raises(ValueError, match="id"):
        _facets_like(
            bandit, name, support=(_skip_row(name, id="scanner.another-scanner.x"),)
        )


def test_a_row_planted_on_a_scanners_support_field_is_evaluated(
    host: Callable[[str], None],
) -> None:
    name = "planted-scanner"
    row = _skip_row(name, "darwin")
    stand_in = _stand_in(_facets_like(_class_named("bandit"), name, support=(row,)))
    for os_token in SYSTEMS:
        host(os_token)
        assert stand_in().unsupported_platform_reason() == (
            row.reason if os_token == "darwin" else None
        )
    register = opsf.scanner_support_register([stand_in])
    assert register.row(row.id) is row
    assert register.refusal(name, "darwin") == row.reason
    assert register.refusal(name, "linux") is None
    # Another scanner of the same session never reads it.
    assert register.refusal("bandit", "darwin") is None


def test_a_row_that_does_not_skip_the_scanner_is_no_refusal(
    host: Callable[[str], None],
) -> None:
    name = "planted-scanner"
    degraded = _skip_row(
        name,
        "darwin",
        id=f"scanner.{name}.darwin-slow",
        level=sr.SupportLevel.DEGRADED,
        behavior=sr.Behavior.CONTINUES,
        lost="a function of the planted scanner is lost",
    )
    stand_in = _stand_in(
        _facets_like(_class_named("bandit"), name, support=(degraded,))
    )
    host("darwin")
    assert stand_in().unsupported_platform_reason() is None
    assert opsf.scanner_support_register([stand_in]).refusal(name, "darwin") is None


def test_a_row_declared_twice_is_refused_when_the_register_is_gathered() -> None:
    """Rows live where the register put them: a scanner declares only what it adds."""
    shipped = next(row for row in sr.REGISTER.rows if row.scope == "semgrep")
    stand_in = _stand_in(
        _facets_like(_class_named("bandit"), "semgrep", support=(shipped,))
    )
    with pytest.raises(sr.SupportRegisterError, match="declared twice"):
        opsf.scanner_support_register([stand_in])


def test_a_scanner_that_declares_no_register_row_adds_nothing() -> None:
    legacy = type("Legacy", (), {})
    assert opsf.scanner_support_register([legacy]).rows == sr.REGISTER.rows


# ---------------------------------------------------------------------------
# Rows derived from the platforms a downloaded tool has no build for
# ---------------------------------------------------------------------------


def _no_build(register: sr.Register) -> list[sr.SupportRow]:
    return [row for row in register.rows if ".no-build." in row.id]


def test_derived_no_build_rows_are_the_pairs_each_pinned_binary_lacks() -> None:
    binaries = pinned_binaries(_universe())
    assert binaries, "no pinned binary was found, so nothing below means anything"
    expected = {
        (binary.scanner, pair)
        for binary in binaries
        for pair in sr.ALL_PLATFORMS
        if pair not in binary.provisionable
    }
    derived = _no_build(opsf.scanner_support_register(_universe()))
    assert {(row.scope, gap_platform(row)) for row in derived} == expected
    assert len(derived) == len(expected)
    assert unallowed_gap_rows(derived) == [], UNALLOWED_GAP


def test_derived_no_build_rows_are_the_ones_the_register_derives_itself() -> None:
    derived = _no_build(opsf.scanner_support_register(_universe()))
    assert derived == list(sr.no_build_rows(pinned_binaries(_universe())))


def test_main_has_no_windows_arm64_build_for_five_scanners() -> None:
    """A fact of the tree, held so that a scanner joining the list is a decision."""
    derived = _no_build(opsf.scanner_support_register(_universe()))
    assert {(row.scope, gap_platform(row)) for row in derived} == {
        (name, "windows/arm64")
        for name in ("grype", "hadolint", "opengrep", "trivy", "trivy-repo")
    }


def test_a_change_to_one_provisionable_set_moves_its_rows_and_no_other() -> None:
    trivy = _class_named("trivy")

    def gaps(provisionable: tuple[str, ...]) -> set[str]:
        stand_in = _stand_in(
            _facets_like(trivy, "planted-trivy", provisionable=provisionable)
        )
        register = opsf.scanner_support_register([stand_in])
        return {
            gap_platform(row)
            for row in _no_build(register)
            if row.scope == "planted-trivy"
        }

    assert gaps(sr.ALL_PLATFORMS) == set()
    assert gaps(all_platforms_but("windows/arm64")) == {"windows/arm64"}
    assert gaps(all_platforms_but("linux/arm64")) == {"linux/arm64"}
    assert gaps(("linux/amd64",)) == set(sr.ALL_PLATFORMS) - {"linux/amd64"}
    # A tool ASH does not download has no builds to lack.
    assert gaps(()) == set()


def test_a_no_build_row_leaves_the_scanner_missing_and_never_skips_it(
    host: Callable[[str], None],
) -> None:
    trivy = _class_named("trivy")
    stand_in = _stand_in(
        _facets_like(
            trivy, "planted-trivy", provisionable=all_platforms_but("windows/arm64")
        )
    )
    register = opsf.scanner_support_register([stand_in])
    (row,) = _no_build(register)
    assert row.behavior is sr.Behavior.SCANNER_MISSING
    host("windows")
    assert stand_in().unsupported_platform_reason() is None
    assert register.refusal("planted-trivy", "windows") is None


# ---------------------------------------------------------------------------
# Rows derived from the interpreter a pin asks uv for
# ---------------------------------------------------------------------------


def _pinned_runtime_scopes(register: sr.Register) -> list[str]:
    return sorted(
        row.scope for row in register.rows if row.id.endswith(".pinned-runtime")
    )


@pytest.mark.parametrize(
    ("interpreter", "expected"),
    [
        ("3.10", []),
        ("3.12", []),
        ("3.13", []),
        ("3.13.9", []),
        ("3.14", ["guarddog"]),
        ("3.14.2", ["guarddog"]),
        ("3.15", ["checkov", "guarddog"]),
        ("3.15.0rc1", ["checkov", "guarddog"]),
    ],
)
def test_a_pinned_runtime_row_matches_only_outside_the_pins_range(
    interpreter: str, expected: list[str]
) -> None:
    register = opsf.scanner_support_register(_universe(), interpreter=interpreter)
    assert _pinned_runtime_scopes(register) == expected


def test_without_an_interpreter_every_pin_is_declared() -> None:
    """The documentation view: what each scanner would run on, whatever ASH runs on."""
    register = opsf.scanner_support_register(_universe())
    assert _pinned_runtime_scopes(register) == ["checkov", "guarddog"]


def test_a_pinned_runtime_row_is_polyfilled_with_a_pinned_runtime_polyfill() -> None:
    register = opsf.scanner_support_register(_universe(), interpreter="3.15")
    for name, request in (("checkov", ">=3.10,<3.15"), ("guarddog", ">=3.10,<3.14")):
        row = register.row(f"scanner.{name}.pinned-runtime")
        assert row.polyfill is not None
        polyfill = register.polyfill(row.polyfill)
        assert (row.scope, row.dimension) == (name, "python")
        assert (row.level, row.behavior) == (
            sr.SupportLevel.POLYFILLED,
            sr.Behavior.CONTINUES,
        )
        assert row.notify is sr.Notify.DECISION
        assert polyfill.kind is sr.PolyfillKind.PINNED_RUNTIME
        assert request in row.reason and request in polyfill.stands_in_for
        assert polyfill.difference is not None and "uv" in polyfill.difference
        # A cell is plain text: no angle bracket, so the range stays out of it.
        assert len(polyfill.cell) <= sr.CELL_LIMIT
        assert "<" not in polyfill.cell and ">" not in polyfill.cell
        assert row.docs == "how-to/supported-configurations.md#configurations"


def test_a_pinned_runtime_row_reaches_a_matrix_cell_only_where_it_applies() -> None:
    """The control for the rows above, read through the cell mapping a matrix uses."""
    outside = opsf.scanner_support_register(_universe(), interpreter="3.15")
    inside = opsf.scanner_support_register(_universe(), interpreter="3.12")
    shown = f"polyfill: {outside.polyfill('checkov-pinned-runtime').cell}"
    windows = {"os": "windows", "host_os": "windows"}
    assert outside.cells("checkov", {}) == shown
    assert outside.cells("checkov", windows) == shown
    assert inside.cells("checkov", {}) == "yes"
    assert inside.cells("checkov", windows) == "yes"
    # A scanner whose pin the interpreter satisfies reads as it did.
    assert outside.cells("bandit", {}) == "yes"


def test_an_interpreter_inside_every_pin_raises_nothing_for_any_scanner() -> None:
    """The must-not-flag control over the whole universe, for each interpreter below."""
    for interpreter in ("3.10", "3.11", "3.12", "3.13"):
        register = opsf.scanner_support_register(_universe(), interpreter=interpreter)
        assert _pinned_runtime_scopes(register) == [], interpreter
        assert [row for row in register.rows if ".shim." in row.id] == []


def test_a_planted_pin_derives_a_row_outside_its_own_range_only() -> None:
    pin = opsf.RuntimeCompatRow(
        runtime=opsf.RuntimeName.PYTHON,
        tool_versions="",
        runtime_request=">=3.11,<3.13",
        resolution=opsf.CompatResolution.PIN,
        reason="the planted tool breaks on CPython 3.13 and later",
    )
    stand_in = _stand_in(
        _facets_like(
            _class_named("bandit"),
            "planted-tool",
            runtime_compat=opsf.RuntimeCompatFacet(rows=(pin,)),
        )
    )
    for interpreter, derived in (("3.10", True), ("3.12", False), ("3.13", True)):
        register = opsf.scanner_support_register([stand_in], interpreter=interpreter)
        assert bool(_pinned_runtime_scopes(register)) is derived, interpreter


def test_two_pins_of_one_scanner_make_one_row_for_their_combined_range() -> None:
    def pin(request: str) -> opsf.RuntimeCompatRow:
        return opsf.RuntimeCompatRow(
            runtime=opsf.RuntimeName.PYTHON,
            tool_versions="",
            runtime_request=request,
            resolution=opsf.CompatResolution.PIN,
            reason=f"the planted tool needs {request}",
        )

    stand_in = _stand_in(
        _facets_like(
            _class_named("bandit"),
            "planted-tool",
            runtime_compat=opsf.RuntimeCompatFacet(
                rows=(pin(">=3.10,<3.15"), pin(">=3.11,<3.14"))
            ),
        )
    )
    register = opsf.scanner_support_register([stand_in], interpreter="3.14")
    (row,) = (row for row in register.rows if row.scope == "planted-tool")
    assert ">=3.10,<3.15" in row.reason and ">=3.11,<3.14" in row.reason
    assert opsf.scanner_support_register([stand_in], interpreter="3.12").rows == (
        sr.REGISTER.rows
    )


# ---------------------------------------------------------------------------
# Rows derived from a launch-time shim
# ---------------------------------------------------------------------------


def _shim_stand_in(request: str = ">=3.14") -> type:
    shim = opsf.RuntimeCompatRow(
        runtime=opsf.RuntimeName.PYTHON,
        tool_versions="",
        runtime_request=request,
        resolution=opsf.CompatResolution.POLYFILL,
        reason="CPython 3.14 changed a call the planted tool makes.",
        polyfill="demo_shim",
        pin_insufficient="no older interpreter satisfies the planted tool's floor",
    )
    return _stand_in(
        _facets_like(
            _class_named("bandit"),
            "planted-tool",
            runtime_compat=opsf.RuntimeCompatFacet(rows=(shim,)),
        )
    )


def test_a_polyfill_row_of_the_runtime_facet_makes_a_shim_row() -> None:
    register = opsf.scanner_support_register([_shim_stand_in()], interpreter="3.14")
    row = register.row("scanner.planted-tool.shim.demo-shim")
    assert row.polyfill is not None
    polyfill = register.polyfill(row.polyfill)
    assert (row.scope, row.dimension) == ("planted-tool", "python")
    assert (row.level, row.behavior) == (
        sr.SupportLevel.POLYFILLED,
        sr.Behavior.CONTINUES,
    )
    assert polyfill.kind is sr.PolyfillKind.SHIM
    assert polyfill.difference == "CPython 3.14 changed a call the planted tool makes."
    assert len(polyfill.cell) <= sr.CELL_LIMIT
    assert register.cells("planted-tool", {}) == f"polyfill: {polyfill.cell}"


@pytest.mark.parametrize(
    ("interpreter", "applies"),
    [("3.13", False), ("3.14", True), ("3.15", True), (None, True)],
)
def test_a_shim_row_applies_where_the_shim_covers_the_interpreter(
    interpreter: str | None, applies: bool
) -> None:
    register = opsf.scanner_support_register(
        [_shim_stand_in()], interpreter=interpreter
    )
    found = [row.id for row in register.rows if ".shim." in row.id]
    assert found == (["scanner.planted-tool.shim.demo-shim"] if applies else [])


def test_no_builtin_scanner_declares_a_shim() -> None:
    """None exists in production; the first one to arrive changes this line."""
    register = opsf.scanner_support_register(_universe())
    assert [row.id for row in register.rows if ".shim." in row.id] == []


# ---------------------------------------------------------------------------
# The gathered register
# ---------------------------------------------------------------------------


def test_the_gathered_register_is_the_shipped_register_with_rows_added() -> None:
    shipped_rows = sr.REGISTER.rows
    shipped_polyfills = sr.REGISTER.polyfills
    register = opsf.scanner_support_register(_universe(), interpreter="3.15")
    assert register.rows[: len(shipped_rows)] == shipped_rows
    assert register.polyfills[: len(shipped_polyfills)] == shipped_polyfills
    assert register.paths == sr.REGISTER.paths
    assert register.profiles == sr.REGISTER.profiles
    assert register.not_declared == sr.REGISTER.not_declared
    expected = {
        f"scanner.{binary.scanner}.no-build.{pair.replace('/', '-')}"
        for binary in pinned_binaries(_universe())
        for pair in sr.ALL_PLATFORMS
        if pair not in binary.provisionable
    } | {"scanner.checkov.pinned-runtime", "scanner.guarddog.pinned-runtime"}
    assert {row.id for row in register.rows[len(shipped_rows) :]} == expected
    assert {
        polyfill.id for polyfill in register.polyfills[len(shipped_polyfills) :]
    } == {"checkov-pinned-runtime", "guarddog-pinned-runtime"}


def test_gathering_changes_nothing_the_shipped_register_holds() -> None:
    before = (sr.REGISTER.rows, sr.REGISTER.polyfills)
    opsf.scanner_support_register(_universe(), interpreter="3.15")
    assert (sr.REGISTER.rows, sr.REGISTER.polyfills) == before


def test_every_builtin_scanner_gathers_for_each_interpreter_3_10_to_3_15() -> None:
    for minor in range(10, 16):
        register = opsf.scanner_support_register(_universe(), interpreter=f"3.{minor}")
        # The register validates itself as a whole: an id declared twice, a polyfill
        # nobody declared or a row with no way out would have raised by now.
        assert len(register.rows) >= len(sr.REGISTER.rows)


def test_an_interpreter_that_is_no_version_is_refused() -> None:
    with pytest.raises(ValueError, match="not a PEP 440 version"):
        opsf.scanner_support_register(_universe(), interpreter="three point fifteen")


# ---------------------------------------------------------------------------
# Nothing here costs a command
# ---------------------------------------------------------------------------

_LAZY_DRIVER = """
import json
import sys

{first}
import automated_security_helper.base.scanner_operational_facets as opsf
import automated_security_helper.base.scanner_plugin  # noqa: F401

opsf.PlatformsFacet(provisionable=(), note="a note")
watched = (
    "automated_security_helper.base.support_register",
    "automated_security_helper.utils.host_facts",
)
print(json.dumps([name for name in watched if name in sys.modules]))
"""


def _imported(first: str) -> list[str]:
    completed = subprocess.run(  # nosec B603 - fixed argv, no shell
        [
            sys.executable,
            "-I",
            "-c",
            importing_this_checkout(_LAZY_DRIVER.format(first=first)),
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr
    result: list[str] = json.loads(completed.stdout.splitlines()[-1])
    return result


def test_the_scanner_base_loads_neither_the_register_nor_the_reader() -> None:
    assert _imported("") == []


def test_the_import_check_sees_the_register_when_something_imports_it() -> None:
    """The control: the same child reports both modules once one of them is imported."""
    first = (
        "import automated_security_helper.base.support_register\n"
        "import automated_security_helper.utils.host_facts"
    )
    assert _imported(first) == [
        "automated_security_helper.base.support_register",
        "automated_security_helper.utils.host_facts",
    ]


# ---------------------------------------------------------------------------
# support_facts: what a scanner learned at the decision
# ---------------------------------------------------------------------------


def test_the_default_support_facts_are_empty() -> None:
    assert ScannerPluginBase.support_facts(object()) == {}  # type: ignore[attr-defined,arg-type]
    own = {
        _facets(cls).scanner_name
        for cls in _universe()
        if cls.support_facts is not ScannerPluginBase.support_facts  # type: ignore[attr-defined]
    }
    assert own == {"guarddog"}


@pytest.fixture
def guarddog(
    tmp_path: Path, host: Callable[[str], None], monkeypatch: pytest.MonkeyPatch
) -> Callable[..., Any]:
    """A GuardDog scanner on a Linux host, with the tool's version probe replaced."""
    from automated_security_helper.base.plugin_context import PluginContext
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.plugin_modules.ash_guarddog_plugins import (
        guarddog_scanner as module,
    )

    host("linux")
    monkeypatch.setattr(
        module.GuardDogScanner,
        "_get_uv_tool_version",
        lambda self, name, package_name=None: "3.2.0",
    )

    def make(**options: Any) -> Any:
        source = tmp_path / "src"
        output = tmp_path / "out"
        source.mkdir(exist_ok=True)
        output.mkdir(exist_ok=True)
        context = PluginContext(
            source_dir=source,
            output_dir=output,
            work_dir=output / "converted",
            config=AshConfig(),
        )
        return module.GuardDogScanner(
            context=context,
            config=module.GuardDogScannerConfig(
                enabled=True,
                options=module.GuardDogScannerConfigOptions(**options),
            ),
        )

    return make


#: What GuardDog prints when nono cannot apply its kernel sandbox.
NONO_UNAVAILABLE = (
    "ERROR: Kernel-level sandbox is not available on this platform. "
    "Use --no-sandbox to scan without it.\n"
)
A_SCAN = ({"returncode": 0}, '{"results": {}, "errors": {}}', "")


def _scan_one_package(
    scanner: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    answers: list[tuple[dict[str, Any], str, str]],
) -> list[list[str]]:
    """Run the scanner's own sandbox branches on one package, GuardDog answering from
    ``answers`` in order. Returns each argv it was run with."""
    from automated_security_helper.plugin_modules.ash_guarddog_plugins import (
        guarddog_scanner as module,
    )

    calls: list[list[str]] = []
    remaining = list(answers)

    def invoke(
        self: Any, argv: Any, invocation_dir: Any, timeout: Any, env: Any = None
    ):
        calls.append(list(argv))
        return remaining.pop(0)

    monkeypatch.setattr(module.GuardDogScanner, "_invoke", invoke)
    staging = tmp_path / "staging"
    staging.mkdir(exist_ok=True)
    scanner._scan_package(
        module._Target("scan", "pypi", staging, ""), staging, tmp_path / "invocation"
    )
    return calls


def test_guarddog_reports_nothing_before_anything_ran(
    guarddog: Callable[..., Any],
) -> None:
    assert guarddog().support_facts() == {}


def test_guarddog_reports_its_own_sandbox_when_a_scan_ran_under_it(
    guarddog: Callable[..., Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for mode in ("auto", "required"):
        scanner = guarddog(sandbox=mode)
        calls = _scan_one_package(scanner, tmp_path, monkeypatch, [A_SCAN])
        assert calls and "--no-sandbox" not in calls[0], mode
        assert scanner.support_facts() == {"tool_sandbox": "own"}, mode


def test_guarddog_reports_the_sandbox_nono_could_not_apply(
    guarddog: Callable[..., Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanner = guarddog(sandbox="auto")
    unavailable = ({"returncode": 1}, "", NONO_UNAVAILABLE)
    calls = _scan_one_package(scanner, tmp_path, monkeypatch, [unavailable, A_SCAN])
    assert [("--no-sandbox" in argv) for argv in calls] == [False, True]
    assert scanner.support_facts() == {"tool_sandbox": "unavailable"}


def test_guarddog_reports_a_replaced_sandbox_when_ash_confines_the_scan(
    guarddog: Callable[..., Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from automated_security_helper.plugin_modules.ash_guarddog_plugins import (
        guarddog_scanner as module,
    )

    scope = types.SimpleNamespace(backend=types.SimpleNamespace(name="sandbox-exec"))
    monkeypatch.setattr(module, "active_scope", lambda: scope)
    scanner = guarddog(sandbox="auto")
    calls = _scan_one_package(scanner, tmp_path, monkeypatch, [A_SCAN])
    assert calls and "--no-sandbox" in calls[0]
    assert scanner.support_facts() == {"tool_sandbox": "replaced"}


def test_guarddog_reports_no_sandbox_fact_for_the_modes_that_run_without_one(
    guarddog: Callable[..., Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disabled = guarddog(sandbox="disabled")
    _scan_one_package(disabled, tmp_path, monkeypatch, [A_SCAN])
    assert disabled.support_facts() == {}
    # `required` fails the target when nono cannot apply, so no scan ran without it.
    required = guarddog(sandbox="required")
    refused = ({"returncode": 1}, "", NONO_UNAVAILABLE)
    _scan_one_package(required, tmp_path, monkeypatch, [refused])
    assert required.support_facts() == {}


def test_a_new_scan_starts_with_no_sandbox_fact(
    guarddog: Callable[..., Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanner = guarddog(sandbox="auto")
    _scan_one_package(scanner, tmp_path, monkeypatch, [A_SCAN])
    assert scanner.support_facts() == {"tool_sandbox": "own"}
    empty = tmp_path / "nothing-to-scan"
    empty.mkdir()
    scanner.scan(target=empty, target_type="source")
    assert scanner.support_facts() == {}
