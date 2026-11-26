"""A tool pinned by its plugin's own module: ``MODULE_PINS`` in the pin checker.

Why this file exists
--------------------
Polaris, the alpha Kubernetes scanner's tool, is pinned inside its plugin
(``ash_polaris_plugins/polaris_install.py``: the release tag, one asset per platform and
two digests per asset), because an alpha plugin must not need an edit to
``tool_downloads.py`` to exist. Only its license entry is in ``tool_downloads.py``. The
checker had no kind for a pin like that, so it refused the entry as one that no table
names, and the weekly run exited 2 before it looked at any pin.

What is checked
---------------
* The real Polaris pin is a module pin, looked up on the GitHub releases of the
  repository its module downloads from, and what the script reads out of the module's
  source is what the module holds when it is imported.
* Every way the module cannot be read is refused, naming the module and the global,
  and each refusal has a case that is not refused beside it.
* A pin that is behind names the module's file and every table in it that a bump
  replaces, and the module's file is not listed as a copy of its own digests.

The modules read here are planted in a temporary directory. No test touches the
network, and the ``git grep`` that finds copies of a digest is faked unless a test says
it runs it.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import re
import socket
import subprocess  # nosec B404 - CompletedProcess only; nothing is started here
import sys
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from automated_security_helper.plugin_modules.ash_polaris_plugins import polaris_install

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "check_pinned_tool_versions.py"


def _load_script():
    spec = importlib.util.spec_from_file_location(
        "_check_pinned_tool_module_pins", SCRIPT
    )
    assert spec and spec.loader, f"cannot load {SCRIPT}"
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


checker = _load_script()


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a unit test reached the network")

    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", refuse)
    monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", refuse)
    monkeypatch.setattr(urllib.request.FTPHandler, "ftp_open", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.fixture(autouse=True)
def _recorded_apt_indexes(monkeypatch):
    """main() also checks the Dockerfile's apt pins; answer from the recorded indexes."""
    fixtures = REPO_ROOT / "tests" / "test_data" / "apt_indices"
    monkeypatch.setattr(
        checker,
        "APT_INDEX_FETCHER",
        lambda url: (
            fixtures / url.removeprefix("https://").removesuffix(".xz")
        ).read_text(encoding="utf-8"),
    )


@pytest.fixture
def pins():
    """A fresh copy of tool_downloads per test, so monkeypatching it is local."""
    return checker.load_pins_module()


# ---------------------------------------------------------------------------
# The real pin
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestThePolarisPin:
    def _pin(self, pins: Any) -> Any:
        return {p.tool: p for p in checker.enumerate_pins(pins)}["polaris"]

    def test_it_is_a_module_pin_on_the_repository_its_module_downloads_from(self, pins):
        pin = self._pin(pins)
        assert (pin.kind, pin.ecosystem) == (checker.MODULE_PIN, checker.GITHUB)
        assert pin.version == polaris_install.POLARIS_VERSION
        assert pin.project == "FairwindsOps/polaris"
        assert polaris_install._RELEASE_BASE.startswith(
            f"https://github.com/{pin.project}/"
        )
        assert pin.pinned_in == (
            "polaris_install.POLARIS_VERSION",
            "THIRD_PARTY_LICENSES",
        )
        assert pin.source == REPO_ROOT / checker.MODULE_PINS["polaris"].file

    def test_the_declaration_names_globals_the_module_has(self):
        """Read by importing the module, apart from the script's own reading."""
        spec = checker.MODULE_PINS["polaris"]
        assert REPO_ROOT / spec.file == Path(polaris_install.__file__).resolve()
        for name in (
            spec.version,
            spec.release_base,
            spec.assets,
            spec.archive_digests,
            spec.executable_digests,
        ):
            assert name is not None and hasattr(polaris_install, name), name

    def test_what_the_script_reads_is_what_the_module_holds_when_imported(self):
        """The control for every refusal below: the real file reads, and reads right."""
        spec = checker.MODULE_PINS["polaris"]
        values = checker._read_module_pin("polaris", spec, REPO_ROOT / spec.file)
        assert values.version == polaris_install.POLARIS_VERSION
        assert values.release_base == polaris_install._RELEASE_BASE
        assert values.assets == tuple(polaris_install.ASSETS.values())
        assert values.archive_digests == polaris_install.ARCHIVE_SHA256
        assert values.executable_digests == polaris_install.MEMBER_SHA256

    def test_the_weekly_lookup_asks_github_about_that_repository(self, pins):
        pin = self._pin(pins)
        asked: list[str] = []

        def judged(answer: str) -> str:
            def lookup(project: str) -> str:
                asked.append(project)
                return answer

            (result,) = checker.check([pin], {checker.GITHUB: lookup})
            return result.status

        assert judged(pin.version) == "current"
        assert judged("v99.0.0") == "outdated"
        assert judged("v0.0.1") == "ahead"
        assert asked == ["FairwindsOps/polaris"] * 3

    def test_a_lookup_that_fails_is_an_error_and_exits_two(self, pins):
        def broken(project: str) -> str:
            raise OSError("no route to host")

        results = checker.check([self._pin(pins)], {checker.GITHUB: broken})
        assert [r.status for r in results] == ["error"]
        assert checker.exit_code(results, fail_on_outdated=True) == checker.EXIT_ERROR

    def test_a_release_after_the_pin_fails_the_run_and_names_the_module(
        self, monkeypatch, capsys
    ):
        """main() over the real pins, every upstream at its pin but Polaris's."""
        versions = {
            p.project: p.version
            for p in checker.enumerate_pins(checker.load_pins_module())
        }
        versions["FairwindsOps/polaris"] = "v99.0.0"

        def gem_releases(project: str) -> list[dict[str, Any]]:
            return [
                {
                    "number": versions[project],
                    "prerelease": False,
                    "platform": "ruby",
                    "ruby_version": ">= 0",
                }
            ]

        monkeypatch.setattr(
            checker,
            "DEFAULT_FETCHERS",
            {
                checker.GITHUB: versions.__getitem__,
                checker.PYPI: versions.__getitem__,
                checker.RUBYGEMS: gem_releases,
            },
        )
        code = checker.main(["--fail-on-outdated"])
        out = capsys.readouterr().out

        pinned = re.escape(polaris_install.POLARIS_VERSION)
        assert code == checker.EXIT_OUTDATED, out
        assert re.search(rf"\npolaris\s+{pinned}\s+v99\.0\.0\s+outdated", out), out
        module_file = checker.MODULE_PINS["polaris"].file
        assert f"POLARIS_VERSION in {module_file} -> v99.0.0" in out
        for table in ("ASSETS", "ARCHIVE_SHA256", "MEMBER_SHA256"):
            assert f"{table} in {module_file}" in out, table
        assert 'THIRD_PARTY_LICENSES["polaris"].version -> v99.0.0' in out


# ---------------------------------------------------------------------------
# Planted modules
# ---------------------------------------------------------------------------

_FILE = "plugins/fakemod_install.py"
_ASSETS = {
    ("linux", "amd64"): "fakemod_1.2.3_linux_amd64.tar.gz",
    ("linux", "arm64"): "fakemod_1.2.3_linux_arm64.tar.gz",
}
_ARCHIVE = {
    name: hashlib.sha256(f"archive {name}".encode()).hexdigest()
    for name in _ASSETS.values()
}
_MEMBER = {
    name: hashlib.sha256(f"member {name}".encode()).hexdigest()
    for name in _ASSETS.values()
}
_GLOBALS = {
    "version": "FAKE_VERSION",
    "base": "_RELEASE_BASE",
    "assets": "ASSETS",
    "archive": "ARCHIVE_SHA256",
    "member": "MEMBER_SHA256",
}


def _source(**lines: str) -> str:
    """A planted module's source. A keyword replaces one line; "" drops it."""
    parts = {
        "version": 'FAKE_VERSION = "v1.2.3"',
        "base": '_RELEASE_BASE = "https://github.com/example/fakemod/releases/download"',
        # Annotated, as the real module spells it.
        "assets": f"ASSETS: dict = {_ASSETS!r}",
        "archive": f"ARCHIVE_SHA256 = {_ARCHIVE!r}",
        "member": f"MEMBER_SHA256 = {_MEMBER!r}",
    }
    parts.update(lines)
    return "\n".join(line for line in parts.values() if line) + "\n"


Plant = Callable[..., "tuple[Path, Any]"]


@pytest.fixture
def plant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pins: Any) -> Plant:
    """Plant a module pin for ``fakemod``: ``(repo root, a pins namespace that has it)``.

    ``MODULE_PINS`` is replaced with the one planted tool, and the namespace holds
    nothing else but the two gems every enumeration reads, so a planted root has no
    need of the real plugin modules.
    """

    def _plant(
        source: "str | bytes | None" = None,
        *,
        write: bool = True,
        with_license: bool = True,
        **entry_changes: Any,
    ) -> "tuple[Path, Any]":
        if write:
            target = tmp_path / _FILE
            target.parent.mkdir(parents=True, exist_ok=True)
            content = _source() if source is None else source
            if isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content, encoding="utf-8")
        monkeypatch.setattr(
            checker,
            "MODULE_PINS",
            {
                "fakemod": checker.ModulePin(
                    file=_FILE,
                    version="FAKE_VERSION",
                    release_base="_RELEASE_BASE",
                    assets="ASSETS",
                    archive_digests="ARCHIVE_SHA256",
                    executable_digests="MEMBER_SHA256",
                )
            },
        )
        fields: dict[str, Any] = {
            "tool": "fakemod",
            "version": "v1.2.3",
            "license": "Apache-2.0",
            "repository": "https://github.com/example/fakemod",
            "commit": "0" * 40,
            "files": (pins.LicenseFile("LICENSE"),),
        }
        fields.update(entry_changes)
        namespace = SimpleNamespace(
            TOOL_VERSIONS={},
            THIRD_PARTY_LICENSES=(
                {"fakemod": pins.ThirdPartyLicense(**fields)} if with_license else {}
            ),
            CFN_NAG_GEM_VERSION="0.8.10",
            BUNDLER_VERSION="2.6.9",
        )
        return tmp_path, namespace

    return _plant


def _fakemod(pins: Any, root: Path) -> Any:
    return {p.tool: p for p in checker.enumerate_pins(pins, repo_root=root)}["fakemod"]


@pytest.mark.unit
class TestAModulePinIsEnumerated:
    def test_a_module_that_agrees_with_its_license_entry_is_a_pin(self, plant):
        root, pins = plant()
        pin = _fakemod(pins, root)
        assert (pin.kind, pin.ecosystem, pin.project) == (
            checker.MODULE_PIN,
            checker.GITHUB,
            "example/fakemod",
        )
        assert pin.version == "v1.2.3"
        assert pin.pinned_in == ("fakemod_install.FAKE_VERSION", "THIRD_PARTY_LICENSES")
        assert pin.source == root / _FILE

    def test_a_declaration_with_no_license_entry_is_still_a_pin(self, plant):
        """Declared is enough: a pin nobody lists a license for is not skipped."""
        root, pins = plant(with_license=False)
        pin = _fakemod(pins, root)
        assert pin.kind == checker.MODULE_PIN
        assert pin.pinned_in == ("fakemod_install.FAKE_VERSION",)

    def test_the_executable_table_is_optional(self, plant, monkeypatch):
        root, pins = plant(_source(member=""))
        spec = dataclasses.replace(
            checker.MODULE_PINS["fakemod"], executable_digests=None
        )
        monkeypatch.setitem(checker.MODULE_PINS, "fakemod", spec)
        assert _fakemod(pins, root).kind == checker.MODULE_PIN

    def test_the_module_is_read_not_imported(self, plant):
        """Nothing in it runs: the script has no package to import it with."""
        source = "import a_package_that_is_not_installed\nraise SystemExit(3)\n"
        root, pins = plant(source + _source())
        assert _fakemod(pins, root).version == "v1.2.3"

    def test_a_name_bound_in_a_function_or_class_is_not_the_pin(self, plant):
        tail = 'def f():\n    FAKE_VERSION = "v9.9.9"\n\nclass C:\n    FAKE_VERSION = "v8.8.8"\n'
        root, pins = plant(_source() + tail)
        assert _fakemod(pins, root).version == "v1.2.3"

    def test_an_entry_no_declaration_names_is_refused(self, plant, monkeypatch):
        """Control: the refusal this kind exists to replace, for an entry left out."""
        root, pins = plant()
        monkeypatch.setattr(checker, "MODULE_PINS", {})
        with pytest.raises(checker.PinEnumerationError) as raised:
            checker.enumerate_pins(pins, repo_root=root)
        assert "fakemod" in str(raised.value)
        assert "MODULE_PINS" in str(raised.value)
        assert "PIN_KINDS" in str(raised.value)


@pytest.mark.unit
class TestAModulePinThatCannotBeReadIsRefused:
    def _refused(self, plant, *args: Any, **kwargs: Any) -> str:
        root, pins = plant(*args, **kwargs)
        with pytest.raises(checker.PinEnumerationError) as raised:
            checker.enumerate_pins(pins, repo_root=root)
        return str(raised.value)

    @pytest.mark.parametrize("line", sorted(_GLOBALS))
    def test_a_global_that_is_gone_is_refused_naming_it(self, plant, line):
        message = self._refused(plant, _source(**{line: ""}))
        assert f"no module-level {_GLOBALS[line]}" in message
        assert _FILE in message and "MODULE_PINS" in message

    def test_a_module_that_is_not_there_is_refused(self, plant):
        message = self._refused(plant, write=False)
        assert _FILE in message and "cannot be read" in message

    @pytest.mark.parametrize(
        ("source", "why"),
        [
            ("def broken(:\n", "SyntaxError"),
            (b"\xff\xfe = 1\n", "UnicodeDecodeError"),
        ],
        ids=["not python", "not utf-8"],
    )
    def test_a_module_that_does_not_parse_is_refused(self, plant, source, why):
        message = self._refused(plant, source)
        assert "cannot be read" in message and why in message

    @pytest.mark.parametrize(
        ("line", "replacement"),
        [
            ("version", 'FAKE_VERSION = "v" + "1.2.3"'),
            ("version", 'FAKE_VERSION = os.environ["FAKE_VERSION"]'),
            ("base", "_RELEASE_BASE = BASE + '/releases/download'"),
            ("assets", "ASSETS = dict(zip(PLATFORMS, FILES))"),
            ("archive", "ARCHIVE_SHA256 = {FILE: DIGEST}"),
        ],
    )
    def test_a_global_built_when_the_module_runs_is_refused(
        self, plant, line, replacement
    ):
        message = self._refused(plant, _source(**{line: replacement}))
        assert f"{_GLOBALS[line]} is not a literal" in message

    def test_a_global_assigned_twice_is_refused(self, plant):
        message = self._refused(plant, _source() + 'FAKE_VERSION = "v1.2.4"\n')
        assert "FAKE_VERSION is not assigned once as a plain literal" in message

    def test_a_global_changed_by_an_augmented_assignment_is_refused(self, plant):
        extra = (
            '\nASSETS |= {("darwin", "arm64"): "fakemod_1.2.3_darwin_arm64.tar.gz"}\n'
        )
        message = self._refused(plant, _source() + extra)
        assert "ASSETS is not assigned once as a plain literal" in message

    @pytest.mark.parametrize(
        ("line", "replacement", "wanted"),
        [
            ("version", "FAKE_VERSION = 123", "a version string"),
            ("version", 'FAKE_VERSION = "  "', "a version string"),
            ("base", "_RELEASE_BASE = ('https://github.com/a/b',)", "a URL string"),
            ("assets", 'ASSETS = ["fakemod_1.2.3_linux_amd64.tar.gz"]', "a table"),
            ("assets", "ASSETS = {}", "a table of asset file names"),
            ("assets", "ASSETS = {('linux', 'amd64'): 5}", "a table of asset"),
            ("archive", 'ARCHIVE_SHA256 = {"fakemod.tar.gz": 5}', "a table of SHA256"),
            ("member", "MEMBER_SHA256 = []", "a table of SHA256"),
        ],
    )
    def test_a_global_of_another_shape_is_refused(
        self, plant, line, replacement, wanted
    ):
        message = self._refused(plant, _source(**{line: replacement}))
        assert f"{_GLOBALS[line]} is a " in message
        assert f"not {wanted}" in message

    def test_a_release_url_off_github_is_refused_naming_the_global(self, plant):
        base = '_RELEASE_BASE = "https://gitlab.example.com/example/fakemod/-/releases"'
        message = self._refused(plant, _source(base=base))
        assert "not a github.com URL" in message
        assert f"_RELEASE_BASE in {_FILE}" in message

    def test_a_module_ahead_of_its_license_entry_is_a_half_applied_bump(self, plant):
        message = self._refused(plant, _source(version='FAKE_VERSION = "v1.2.4"'))
        assert "half-applied" in message
        assert "v1.2.4" in message and "v1.2.3" in message

    def test_a_license_entry_off_github_is_refused(self, plant):
        message = self._refused(
            plant, repository="https://gitlab.example.com/group/project"
        )
        assert "not a github.com URL" in message

    @pytest.mark.parametrize(
        ("pinned_elsewhere", "name"),
        [
            ("TOOL_VERSIONS", "TOOL_VERSIONS"),
            ("distribution", "a distribution"),
            ("bundled_in", "bundled_in"),
            ("GEM_PINS", "GEM_PINS"),
        ],
    )
    def test_a_tool_that_another_table_pins_too_is_refused(
        self, plant, monkeypatch, pinned_elsewhere, name
    ):
        if pinned_elsewhere == "TOOL_VERSIONS":
            root, pins = plant()
            pins.TOOL_VERSIONS["fakemod"] = "v1.2.3"
        elif pinned_elsewhere == "GEM_PINS":
            root, pins = plant()
            monkeypatch.setitem(checker.GEM_PINS, "fakemod", "CFN_NAG_GEM_VERSION")
        else:
            root, pins = plant(**{pinned_elsewhere: "fakemod"})
        with pytest.raises(checker.PinEnumerationError, match="pick one") as raised:
            checker.enumerate_pins(pins, repo_root=root)
        assert name in str(raised.value)

    def test_a_module_that_nothing_else_pins_is_not_refused_for_that(self, plant):
        """The control for the four refusals above: alone, the same module enumerates."""
        root, pins = plant()
        assert _fakemod(pins, root).kind == checker.MODULE_PIN


# ---------------------------------------------------------------------------
# What a bump changes
# ---------------------------------------------------------------------------


class _FakeGit:
    """``subprocess.run`` for ``git grep -z``, answering as git does for its arguments."""

    def __init__(self, hits: "list[tuple[str, int, bytes]] | None" = None):
        self.hits = hits or []
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> Any:
        self.calls.append(argv)
        out = b"".join(
            path.encode() + b"\0" + str(number).encode() + b"\0" + text + b"\n"
            for path, number, text in self.hits
        )
        return subprocess.CompletedProcess(argv, 0 if self.hits else 1, out, b"")


def _fake_git(monkeypatch, hits=None) -> _FakeGit:
    fake = _FakeGit(hits)
    monkeypatch.setattr(
        checker,
        "subprocess",
        SimpleNamespace(run=fake, TimeoutExpired=subprocess.TimeoutExpired),
    )
    return fake


def _steps(pins: Any, pin: Any, latest: str, root: Path) -> list[str]:
    result = checker.Result(pin, latest, "outdated")
    return checker.bump_steps(pins, result, repo_root=root)


@pytest.mark.unit
class TestAModulePinsBumpSteps:
    def test_a_bump_names_the_module_and_every_table_in_it(self, plant, monkeypatch):
        _fake_git(monkeypatch)
        root, pins = plant()
        steps = "\n".join(_steps(pins, _fakemod(pins, root), "v1.2.4", root))
        for needle in (
            f"FAKE_VERSION in {_FILE} -> v1.2.4",
            (
                f"ASSETS in {_FILE}: the 2 asset file names of fakemod, "
                "1.2.3 -> 1.2.4; check each still exists upstream"
            ),
            (
                f"ARCHIVE_SHA256 in {_FILE}: 2 archive digest(s), keyed by the new "
                "asset file names"
            ),
            (
                f"MEMBER_SHA256 in {_FILE}: 2 executable digest(s), keyed by the new "
                "asset file names"
            ),
            'THIRD_PARTY_LICENSES["fakemod"].version -> v1.2.4',
            "gh api repos/example/fakemod/commits/v1.2.4",
            "git grep -nF 1.2.3",
        ):
            assert needle in steps, f"{needle!r} missing from:\n{steps}"

    def test_the_tables_come_before_the_license_entry(self, plant, monkeypatch):
        _fake_git(monkeypatch)
        root, pins = plant()
        steps = _steps(pins, _fakemod(pins, root), "v1.2.4", root)
        position = {
            name: next(i for i, s in enumerate(steps) if s.startswith(name))
            for name in ("FAKE_VERSION", "ASSETS", "ARCHIVE_SHA256", "MEMBER_SHA256")
        }
        license_at = next(i for i, s in enumerate(steps) if "THIRD_PARTY_LICENSES" in s)
        assert sorted(position.values()) == list(position.values())
        assert max(position.values()) < license_at

    def test_a_module_without_an_executable_table_has_no_step_for_one(
        self, plant, monkeypatch
    ):
        _fake_git(monkeypatch)
        root, pins = plant(_source(member=""))
        spec = dataclasses.replace(
            checker.MODULE_PINS["fakemod"], executable_digests=None
        )
        monkeypatch.setitem(checker.MODULE_PINS, "fakemod", spec)
        steps = "\n".join(_steps(pins, _fakemod(pins, root), "v1.2.4", root))
        assert "ARCHIVE_SHA256" in steps
        assert "executable digest" not in steps and "MEMBER_SHA256" not in steps

    def test_asset_names_that_carry_only_the_major_are_renamed_with_it(
        self, plant, monkeypatch
    ):
        """The shared asset-name step: the same wording a release binary gets."""
        _fake_git(monkeypatch)
        names = {
            ("linux", "amd64"): "fakemod-v1-linux-amd64.tar.gz",
            ("linux", "arm64"): "fakemod-v1-linux-arm64.tar.gz",
        }
        root, pins = plant(_source(assets=f"ASSETS = {names!r}"))
        steps = "\n".join(_steps(pins, _fakemod(pins, root), "v2.0.0", root))
        assert "the 2 asset file names of fakemod that carry only the major" in steps
        assert "v1 -> v2" in steps

    def test_a_pin_with_no_declaration_has_no_steps(self, plant):
        root, pins = plant()
        pin = _fakemod(pins, root)
        with pytest.raises(ValueError, match="MODULE_PINS"):
            checker.bump_steps(
                pins,
                checker.Result(dataclasses.replace(pin, source=None), "v1.2.4", "x"),
                repo_root=root,
            )

    def test_the_kind_is_known_and_has_its_own_steps(self):
        assert checker.MODULE_PIN in checker.PIN_KINDS
        assert checker._KIND_STEPS[checker.MODULE_PIN] is checker._module_pin_steps
        assert set(checker._KIND_STEPS) == set(checker.PIN_KINDS)


@pytest.mark.unit
class TestTheCopiesOfAModulePinsDigests:
    def _search(self, plant, monkeypatch, hits=None) -> "tuple[_FakeGit, list[str]]":
        fake = _fake_git(monkeypatch, hits)
        root, pins = plant()
        steps = _steps(pins, _fakemod(pins, root), "v1.2.4", root)
        return fake, steps

    def test_the_search_covers_the_modules_digests_and_leaves_its_file_out(
        self, plant, monkeypatch
    ):
        fake, _ = self._search(plant, monkeypatch)
        argv = fake.calls[0]
        searched = {argv[i + 1] for i, word in enumerate(argv) if word == "-e"}
        assert set(_ARCHIVE.values()) | set(_MEMBER.values()) <= searched
        excluded = [word for word in argv if word.startswith(":(exclude)")]
        assert excluded == [f":(exclude){checker.PINS_FILE}", f":(exclude){_FILE}"]

    def test_another_file_that_repeats_a_digest_is_named(self, plant, monkeypatch):
        _, steps = self._search(plant, monkeypatch, [("docs/notes.md", 7, b"digest")])
        assert (
            "docs/notes.md:7: a copy of a digest fakemod pins; replace it with the "
            "new value"
        ) in steps

    def test_no_other_file_is_no_step_about_a_copy(self, plant, monkeypatch):
        _, steps = self._search(plant, monkeypatch)
        assert not [s for s in steps if "a copy of a digest" in s]

    def test_a_release_binarys_search_still_leaves_out_only_the_pins_module(
        self, monkeypatch
    ):
        """Control: the module pin's extra exclusion is its own, not every pin's."""
        fake = _fake_git(monkeypatch)
        pins = SimpleNamespace(
            _ASSET_TABLES={"tool": {("linux", "amd64"): "tool_1.0.0_linux.tar.gz"}},
            _DIGESTS={"tool_1.0.0_linux.tar.gz": hashlib.sha256(b"tool").hexdigest()},
            _EXECUTABLE_DIGESTS={},
            _BUNDLE_CONTENTS_DIGESTS={},
            THIRD_PARTY_LICENSES={},
        )
        pin = checker.Pin(
            tool="tool",
            version="v1.0.0",
            ecosystem=checker.GITHUB,
            project="example/tool",
            pinned_in=("TOOL_VERSIONS",),
            kind=checker.RELEASE_BINARY,
        )
        checker._copy_steps(pins, pin, REPO_ROOT)
        excluded = [w for w in fake.calls[0] if w.startswith(":(exclude)")]
        assert excluded == [f":(exclude){checker.PINS_FILE}"]
