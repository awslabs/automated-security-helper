"""``ash dependencies install`` takes the scanners a scan of its config takes.

Reading a config's section of a scanner ASH ships whose manifest gives no typed
section (guarddog's) imports that scanner's plugin module, and the import
registers the scanner for the whole process. A scan takes only ASH's built-in
plugins and those of the modules its config's ``ash_plugin_modules`` names
(``plugins.loader.scan_plugin_filter``). The installer asks that filter for a
scanner of such a module, so a config that holds ``scanners.guarddog`` and does
not name guarddog's module has guarddog neither built nor option-checked, as a
scan of the same file never loads it. What the command installs it installs from
the plugins it built, so a scanner it does not build is not installed either.

The command is driven for real through the install tests' runner
(``dependencies_install_support.run_install``), with the plugin registry left as
it is and guarddog's module imported by the test itself, so the scanner is
registered whatever ran before. Nothing is installed, and no command is run.
What the command takes is read from what it does:

- Its option check reads the sections of the plugins it takes. The config gives
  trivy-repo, a scanner of a module it names, and guarddog an option each refuses,
  and the refusal names the sections the check read. The check comes before the
  first build, so a refused run has built nothing.
- It builds those plugins. The config then gives each section nothing to refuse,
  the check lets it through, and the build of every plugin is replaced by a
  refusal (``_stub_the_builds``), which the command reports by the plugin's name,
  so its report names each plugin it built and none is made.
"""

import importlib
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Set

import pytest
import yaml

from automated_security_helper.cli import dependencies as dependencies_module
from automated_security_helper.core.exceptions import ASHConfigValidationError
from tests.unit.cli.dependencies_install_support import Scene, run_install

pytestmark = pytest.mark.unit

#: The module that declares guarddog's scanner.
GUARDDOG_MODULE = "automated_security_helper.plugin_modules.ash_guarddog_plugins"

#: A module the config names in every run, whose trivy-repo scanner is the one a
#: named module gives the run.
TRIVY_MODULE = "automated_security_helper.plugin_modules.ash_trivy_plugins"

#: What the stand-in for a plugin's build raises, and so what the command's report
#: of that build ends with.
BUILD_STUBBED = "build stubbed"

#: The command's line for a plugin whose build raised: the plugin's class name.
_BUILD_REPORT = re.compile(
    r"Plugin (\w+) could not be loaded: .*" + re.escape(BUILD_STUBBED)
)


class _Run(NamedTuple):
    scene: Scene
    #: The option check's refusals, in the words it raised them in.
    refusals: List[str]


def _registered() -> Set[str]:
    """The class names of the scanners the process has registered."""
    return {
        plugin.__name__
        for plugin in dependencies_module.ash_plugin_manager.plugin_modules("scanner")
    }


@pytest.fixture
def guarddog_registered() -> None:
    """guarddog's scanner is in the process's registry whatever ran before this
    test: its module is imported here, as the read of a config's section imports
    it, and the registry is asked."""
    importlib.import_module(GUARDDOG_MODULE)
    assert "GuardDogScanner" in _registered(), sorted(_registered())


def _stub_the_builds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the build of every plugin with a refusal, so that none is made.

    The command makes one ``PluginContext`` to load the plugin modules its config
    names, then one for each plugin it builds, ahead of the plugin's own
    constructor. The first is made by the command's own function and kept. Every
    other is replaced by a refusal, which the build reports ("Plugin X could not
    be loaded") and goes on from. The first is kept only when that function asks
    for it, so a command changed to ask for its contexts another way has every
    build refused: the stand-in never lets a plugin be built.
    """
    real = dependencies_module.PluginContext
    calls = 0

    def context(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1 and sys._getframe(1).f_code.co_name == "install_dependencies":
            return real(*args, **kwargs)
        raise RuntimeError(BUILD_STUBBED)

    monkeypatch.setattr(dependencies_module, "PluginContext", context)


def _config(tmp_path: Path, *, named: bool, refused_option: bool) -> Path:
    """A config that names trivy's module, and guarddog's when ``named``, and holds
    a section for each of the two scanners: one with an option the scanner's model
    refuses when ``refused_option``, else one with nothing to refuse."""

    def section() -> Dict[str, Any]:
        # Each section gets its own mapping: one shared object would be written as
        # a YAML anchor and alias, which the config parser refuses.
        if refused_option:
            return {"options": {"no_such_option": True}}
        return {"enabled": True}

    config = tmp_path / "cfg.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "ash_plugin_modules": (
                    [TRIVY_MODULE, GUARDDOG_MODULE] if named else [TRIVY_MODULE]
                ),
                "scanners": {"trivy-repo": section(), "guarddog": section()},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    return config


def _install(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    named: bool,
    refused_option: bool,
) -> _Run:
    """``ash dependencies install --config cfg.yaml`` with no ``--tool``, for a
    config that holds guarddog's section and trivy-repo's and names trivy's
    module, and guarddog's too when ``named``."""
    monkeypatch.setenv("ASH_BIN_PATH", str(tmp_path / "bin"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    config = _config(tmp_path, named=named, refused_option=refused_option)

    refusals: List[str] = []
    check = dependencies_module.refuse_unknown_options_of_registered

    def recording_check(*args: Any, **kwargs: Any) -> None:
        try:
            check(*args, **kwargs)
        except ASHConfigValidationError as refusal:
            refusals.append(str(refusal))
            raise

    monkeypatch.setattr(
        dependencies_module, "refuse_unknown_options_of_registered", recording_check
    )

    _stub_the_builds(monkeypatch)
    scene = Scene()

    def run_command(cmd, shell=False):
        scene.calls.append((list(cmd), shell))
        return 0

    monkeypatch.setattr(dependencies_module, "run_command", run_command)
    # The lookups a finished install makes, which a stubbed run has nothing to look
    # up with: they find nothing, and start nothing.
    monkeypatch.setattr(
        dependencies_module, "find_executable_for_scan", lambda command, root: None
    )
    monkeypatch.setattr(
        dependencies_module, "_uv_tool_executable", lambda command: None
    )
    run_install(scene, monkeypatch, tmp_path, "--config", str(config))
    return _Run(scene, refusals)


def _built(run: _Run) -> List[str]:
    """The plugins the command built, by class name and in the order it built
    them, as its own lines report the builds the test replaced."""
    return _BUILD_REPORT.findall(run.scene.text)


@pytest.mark.usefixtures("guarddog_registered")
@pytest.mark.parametrize("named", [False, True], ids=["not-named", "named"])
def test_the_option_check_reads_guarddogs_section_only_when_its_module_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: bool
) -> None:
    """guarddog is registered either way. The check that refuses a bad option
    before any build reads the sections of the plugins the command takes:
    guarddog's only when the config names its module, as a scan's check does, and
    trivy-repo's either way. A refused run has built nothing."""
    run = _install(tmp_path, monkeypatch, named=named, refused_option=True)

    assert run.scene.result.exit_code == 3, run.scene.text
    (refusal,) = run.refusals
    assert "scanners.trivy-repo.options" in refusal, refusal
    assert ("scanners.guarddog.options" in refusal) is named, refusal
    assert _built(run) == [], run.scene.text


@pytest.mark.usefixtures("guarddog_registered")
@pytest.mark.parametrize("named", [False, True], ids=["not-named", "named"])
def test_the_install_builds_guarddog_only_when_the_config_names_its_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: bool
) -> None:
    """guarddog is registered either way, and the config holds its section either
    way. The command builds it only when the config names its module, as a scan
    loads it only then, so with the module unnamed it installs nothing for it. A
    built-in scanner, and the scanner of a module the config names, are built
    either way."""
    run = _install(tmp_path, monkeypatch, named=named, refused_option=False)

    # The check let the config through, and no command died on the way.
    assert run.refusals == [], run.refusals
    assert not isinstance(run.scene.result.exception, Exception), (
        repr(run.scene.result.exception),
        run.scene.text,
    )
    built = _built(run)
    assert {"BanditScanner", "TrivyRepoScanner"} <= set(built), run.scene.text
    assert ("GuardDogScanner" in built) is named, built
    # Stubbed builds leave nothing for the command to install.
    assert run.scene.argvs == []


@pytest.mark.usefixtures("guarddog_registered")
def test_a_command_that_took_every_registered_plugin_would_build_guarddog_unnamed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the test above: the same run, with the install taking every
    registered plugin and no filter, builds guarddog though the config does not
    name its module. So the test above fails for a command whose list of builds
    came from the unfiltered registry."""
    monkeypatch.setattr(
        dependencies_module,
        "_install_takes",
        lambda config: lambda plugin_class: True,
    )

    run = _install(tmp_path, monkeypatch, named=False, refused_option=False)

    assert run.refusals == [], run.refusals
    assert "GuardDogScanner" in _built(run), run.scene.text
