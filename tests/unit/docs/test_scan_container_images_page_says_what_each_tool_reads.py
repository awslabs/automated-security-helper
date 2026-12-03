# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The container images page says what each image tool reads from a daemon.

With a daemon present ASH names it to every image tool, and the tools do not read from
it alike. trivy is given ``--image-src=<engine>,remote``: it reads the daemon's store
first and the registry through its own client otherwise, because its daemon source only
inspects what the daemon already holds. grype and syft are given ``docker:<reference>``
or ``podman:<reference>``, which names a daemon with a local socket as their one source.
Each sentence of the page is held to the argv the tool is given, and the page does not
say that one pull serves every scanner.
"""

from __future__ import annotations

import re

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.asset import ImageLocator
from automated_security_helper.core.container_engine import ContainerEngine
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_builtin.scanners.grype_scanner import (
    GrypeScanner,
    GrypeScannerConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.syft_scanner import (
    SyftScanner,
    SyftScannerConfig,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
    TrivyScanner,
    TrivyScannerConfig,
)
from automated_security_helper.utils.image_tool_targets import (
    stereoscope_sources,
    stereoscope_target,
)
from tests.unit.docs.test_page_claims import CONTENT, assert_on_page

pytestmark = pytest.mark.unit

PAGE = "how-to/scan-container-images.md"
IMAGE_REF = "registry.example.com/team/app:1.2.3"
LOCAL_DAEMONS = [ContainerEngine.DOCKER, ContainerEngine.PODMAN]

TRIVY_SENTENCE = (
    "With a daemon present, trivy is given `trivy image --image-src=<engine>,remote`: "
    "it reads the image from the daemon's store when the daemon holds it and from the "
    "registry, through its own client, when the daemon does not, because trivy's "
    "daemon source only inspects what the daemon already holds and never pulls."
)
STEREOSCOPE_SENTENCE = (
    "With a daemon that has a local socket, grype and syft are given "
    "`docker:<reference>` or `podman:<reference>`, which names the daemon as their one "
    "source, so a daemon that does not hold the image pulls it for them."
)


class Stop(Exception):
    """Ends syft's scan at the point its tool would start."""


def the_page() -> str:
    """The page with every run of whitespace one space."""
    return " ".join((CONTENT / PAGE).read_text(encoding="utf-8").split())


def trivys_option_as_the_page_spells_it(engine: ContainerEngine) -> str:
    """The option in the page's ``trivy image`` span, for ``engine``."""
    span = re.search(r"`trivy image (--image-src=<engine>,remote)`", the_page())
    assert span is not None, "the page spells trivy's image source option"
    return span.group(1).replace("<engine>", engine.value)


def the_targets_as_the_page_spells_them(engine: ContainerEngine) -> str:
    """The ``<engine>:<reference>`` spelling the page gives for ``engine``."""
    spellings = re.findall(r"`((?:docker|podman):<reference>)`", the_page())
    assert spellings == ["docker:<reference>", "podman:<reference>"], spellings
    (spelling,) = [s for s in spellings if s.startswith(f"{engine.value}:")]
    return spelling.replace("<reference>", IMAGE_REF)


def a_context(tmp_path) -> PluginContext:
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    output = tmp_path / "out"
    output.mkdir(exist_ok=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=AshConfig(),
    )


def test_the_page_does_not_say_one_pull_serves_every_scanner():
    assert "one pull serves every scanner" not in the_page()
    assert "content store is the dedup" not in the_page()


@pytest.mark.parametrize("engine", LOCAL_DAEMONS, ids=lambda engine: engine.value)
def test_trivy_is_given_the_daemon_then_the_registry_as_the_page_says(engine, tmp_path):
    assert_on_page(PAGE, TRIVY_SENTENCE)
    scanner = TrivyScanner(context=a_context(tmp_path), config=TrivyScannerConfig())
    scanner._image_engine = engine
    argv, _results, _env = scanner._execute_image_scan(ImageLocator(ref=IMAGE_REF))
    option = trivys_option_as_the_page_spells_it(engine)
    assert option == f"--image-src={engine.value},remote"
    assert argv.count(option) == 1, argv
    assert argv.index(option) < argv.index(IMAGE_REF)


@pytest.mark.parametrize("engine", LOCAL_DAEMONS, ids=lambda engine: engine.value)
def test_grype_is_given_the_daemon_as_its_one_source_as_the_page_says(engine, tmp_path):
    assert_on_page(PAGE, STEREOSCOPE_SENTENCE)
    scanner = GrypeScanner(context=a_context(tmp_path), config=GrypeScannerConfig())
    scanner._image_engine = engine
    scanner._image_engine_socket = str(tmp_path / f"{engine.value}.sock")
    argv, _results, _env = scanner._execute_image_scan(ImageLocator(ref=IMAGE_REF))
    target = the_targets_as_the_page_spells_them(engine)
    assert argv.count(target) == 1, argv
    assert "--from" not in argv, argv
    assert not any(str(token).startswith("registry:") for token in argv), argv


@pytest.mark.parametrize("engine", LOCAL_DAEMONS, ids=lambda engine: engine.value)
def test_syft_is_given_the_daemon_as_its_one_source_as_the_page_says(
    engine, tmp_path, monkeypatch
):
    assert_on_page(PAGE, STEREOSCOPE_SENTENCE)
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    scanner = SyftScanner(context=a_context(tmp_path), config=SyftScannerConfig())
    seen: dict = {}

    def spawn(command, **_kwargs):
        seen["argv"] = list(command)
        raise Stop

    def pre_scan(**_kwargs):
        scanner.dependencies_satisfied = True
        return True

    monkeypatch.setattr(
        type(scanner), "_detect_image_engine", lambda self: (engine, "/run/engine.sock")
    )
    monkeypatch.setattr(scanner, "_pre_scan", pre_scan)
    monkeypatch.setattr(scanner, "_run_subprocess", spawn)
    with pytest.raises(ScannerError):
        scanner.scan_image(ImageLocator(ref=IMAGE_REF))
    argv = seen["argv"]
    target = the_targets_as_the_page_spells_them(engine)
    assert argv.count(target) == 1, argv
    assert "--from" not in argv, argv
    assert not any(str(token).startswith("registry:") for token in argv), argv


@pytest.mark.parametrize("engine", LOCAL_DAEMONS, ids=lambda engine: engine.value)
def test_grype_and_syft_share_the_one_translation_the_page_describes(engine):
    """The spelling the page gives is what the shared translation returns."""
    image = ImageLocator(ref=IMAGE_REF)
    assert stereoscope_target(image, engine) == the_targets_as_the_page_spells_them(
        engine
    )
    assert stereoscope_sources(image, engine) == []
