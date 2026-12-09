# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A layout reaches ``trivy image`` only as a value trivy opens as that layout.

trivy reads ``--input=<value>`` as a path with an optional selector: it cuts the value
at its first ``@`` (a digest) or, when there is none, at its first ``:`` (a tag), and
opens only the part before the cut as the layout directory. A layout whose absolute
path holds either character is therefore not handed over as that bare path. The scan is
a reported clean skip instead (``TrivyScanner._unsupported_image_shape_reason``): trivy
is not started and the other image scanners are unaffected.

With no selector trivy also takes the first manifest the layout's index lists, while the
scan's identity is keyed on the layout's one manifest
(``utils.image_digest_resolver.payload_digest``). So a layout is handed to trivy only
when that reading names one manifest digest; otherwise the scan is a clean skip whose
sentence carries the reading's own reason.

Rows that need a layout path free of ``:`` run on POSIX only: an absolute Windows path
starts with a drive letter and a colon, so every layout path there holds the character
trivy reads as a selector.
"""

from __future__ import annotations

import io
import json
import os
import tarfile
from pathlib import Path

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.asset import ImageLocator
from automated_security_helper.core.container_engine import ContainerEngine
from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
    TrivyScanner,
    TrivyScannerConfig,
)
from automated_security_helper.utils.image_digest_resolver import payload_digest

pytestmark = pytest.mark.unit

IMAGE_REF = "registry.example.com/team/app:1.2.3"
ONE_MANIFEST = f"sha256:{'1' * 64}"
OTHER_MANIFEST = f"sha256:{'2' * 64}"

posix_only = pytest.mark.skipif(
    os.name == "nt",
    reason=(
        "an absolute Windows path starts with a drive letter and a colon, so every "
        "layout path there holds the character trivy reads as a selector"
    ),
)


def _context(tmp_path: Path) -> PluginContext:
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


def _scanner(tmp_path: Path) -> TrivyScanner:
    scanner = TrivyScanner(context=_context(tmp_path), config=TrivyScannerConfig())
    # The engine reading belongs to the scan template; these rows read no socket.
    scanner._image_engine = ContainerEngine.NONE
    return scanner


def _plain_root(tmp_path: Path) -> Path:
    """``tmp_path``, once its own path is known to hold neither selector character.

    A run whose temporary directory holds one is a path the check refuses, so the
    rows that need a plain path have nothing to say there.
    """
    if any(character in tmp_path.absolute().as_posix() for character in "@:"):
        pytest.skip("this run's temporary directory holds '@' or ':'")
    return tmp_path


def _index(*digests: str) -> dict[str, object]:
    return {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": digest,
                "size": 7,
            }
            for digest in digests
        ],
    }


def _layout(
    parent: Path,
    *,
    digests: tuple[str, ...] = (ONE_MANIFEST,),
    index_text: str | None = None,
    with_index: bool = True,
) -> Path:
    """An OCI image-layout directory under ``parent``.

    Its index names ``digests`` unless ``index_text`` is the index's own text, and
    there is no index.json at all with ``with_index`` false.
    """
    layout = parent / "layout"
    layout.mkdir(parents=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    if with_index:
        text = index_text if index_text is not None else json.dumps(_index(*digests))
        (layout / "index.json").write_text(text)
    return layout


def _archive(parent: Path) -> Path:
    parent.mkdir(parents=True, exist_ok=True)
    path = parent / "image.tar"
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo(name="manifest.json")
        info.size = 2
        archive.addfile(info, io.BytesIO(b"[]"))
    return path


def _part_trivy_opens(value: str) -> str:
    """What trivy opens as the layout for an ``--input`` value.

    Its first ``@`` cuts the value, or its first ``:`` when there is no ``@``; the
    part before the cut is the directory (``tryOCI`` in trivy's pkg/fanal/image).
    """
    if "@" in value:
        return value.split("@", 1)[0]
    return value.split(":", 1)[0]


def _input_value(argv: list[str]) -> str:
    (token,) = [argument for argument in argv if argument.startswith("--input=")]
    return token[len("--input=") :]


def _scan_image_without_a_tool(scanner, monkeypatch, locator):
    """``scan_image`` with every way to start trivy replaced by a recorder.

    Returns the scan's result and the list of starts the recorder saw.
    """
    started: list[str] = []

    def _would_start(*args, **kwargs):
        started.append("started")
        raise AssertionError("trivy was started for a layout the scan skips")

    monkeypatch.setattr(
        scanner, "_detect_image_engine", lambda: (ContainerEngine.NONE, None)
    )
    monkeypatch.setattr(scanner, "_execute_image_scan", _would_start)
    monkeypatch.setattr(scanner, "_run_subprocess", _would_start)
    return scanner.scan_image(locator), started


# --- a path trivy would cut ---------------------------------------------------------


def test_a_layout_under_a_directory_named_like_an_email_address_is_a_clean_skip(
    tmp_path,
):
    layout = _layout(tmp_path / "jdoe@corp.example.com")
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_layout=layout)

    reason = scanner._unsupported_image_shape_reason(locator)

    assert reason is not None
    assert "'@' or ':'" in reason
    assert "tag or digest selector" in reason
    assert scanner._image_not_scanned_reason(locator) == reason


@posix_only
def test_a_layout_under_a_directory_named_like_an_image_reference_is_a_clean_skip(
    tmp_path,
):
    layout = _layout(tmp_path / "alpine:3.19")
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_layout=layout)

    reason = scanner._unsupported_image_shape_reason(locator)

    assert reason is not None
    assert "tag or digest selector" in reason
    assert scanner._image_not_scanned_reason(locator) == reason


@posix_only
def test_control_a_layout_under_a_plain_path_is_handed_over_as_it_is(tmp_path):
    layout = _layout(_plain_root(tmp_path))
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_layout=layout)

    assert scanner._unsupported_image_shape_reason(locator) is None
    assert scanner._image_not_scanned_reason(locator) is None
    argv, _results, _env = scanner._execute_image_scan(locator)
    assert f"--input={layout.absolute().as_posix()}" in argv


@pytest.mark.parametrize(
    "directory",
    [
        "plain",
        "jdoe@corp.example.com",
        "app@2",
        pytest.param("alpine:3.19", marks=posix_only),
        pytest.param("registry:5000@sha256", marks=posix_only),
    ],
)
def test_the_value_trivy_is_handed_is_the_value_the_check_judged(tmp_path, directory):
    layout = _layout(tmp_path / directory)
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_layout=layout)

    argv, _results, _env = scanner._execute_image_scan(locator)

    value = _input_value(argv)
    trivy_opens_the_whole_value = _part_trivy_opens(value) == value
    skipped = scanner._unsupported_image_shape_reason(locator) is not None
    assert skipped == (not trivy_opens_the_whole_value), value


@pytest.mark.skipif(os.name != "nt", reason="the drive letter is a Windows colon")
def test_a_windows_layout_is_a_clean_skip_for_its_drive_letter(tmp_path):
    layout = _layout(tmp_path)
    scanner = _scanner(tmp_path)

    reason = scanner._unsupported_image_shape_reason(ImageLocator(oci_layout=layout))

    assert reason is not None
    assert "tag or digest selector" in reason


@pytest.mark.parametrize(
    "directory",
    ["jdoe@corp.example.com", pytest.param("alpine:3.19", marks=posix_only)],
)
def test_trivy_is_not_started_for_a_layout_under_a_path_it_would_cut(
    tmp_path, monkeypatch, directory
):
    locator = ImageLocator(oci_layout=_layout(tmp_path / directory))
    scanner = _scanner(tmp_path)
    expected = scanner._unsupported_image_shape_reason(locator)
    # Before any scan: a layout the check lets through would go on to start trivy.
    assert expected is not None

    result, started = _scan_image_without_a_tool(scanner, monkeypatch, locator)

    assert result is True
    assert started == []
    assert scanner._nothing_scanned_reason == expected


# --- an index that does not name one manifest ---------------------------------------


@posix_only
def test_a_layout_whose_index_lists_two_manifests_is_a_clean_skip(tmp_path):
    digests = (ONE_MANIFEST, OTHER_MANIFEST)
    layout = _layout(_plain_root(tmp_path), digests=digests)
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_layout=layout)

    digest, why = payload_digest(locator)
    reason = scanner._unsupported_image_shape_reason(locator)

    assert digest is None
    assert why
    assert reason is not None
    assert why in reason
    assert scanner._image_not_scanned_reason(locator) == reason


@posix_only
def test_a_layout_with_no_index_is_a_clean_skip(tmp_path):
    layout = _layout(_plain_root(tmp_path), with_index=False)
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_layout=layout)

    digest, why = payload_digest(locator)
    reason = scanner._unsupported_image_shape_reason(locator)

    assert digest is None
    assert "index.json" in why
    assert reason is not None
    assert why in reason
    assert scanner._image_not_scanned_reason(locator) == reason


@posix_only
@pytest.mark.parametrize(
    "index_text",
    [
        "{",
        json.dumps({"schemaVersion": 2}),
        json.dumps(_index()),
        json.dumps(_index("md5:abc")),
    ],
    ids=["not-json", "no-manifests-key", "empty-manifests", "not-a-sha256-digest"],
)
def test_a_layout_whose_index_names_no_manifest_digest_is_a_clean_skip(
    tmp_path, index_text
):
    layout = _layout(_plain_root(tmp_path), index_text=index_text)
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_layout=layout)

    digest, why = payload_digest(locator)
    reason = scanner._unsupported_image_shape_reason(locator)

    assert digest is None
    assert reason is not None
    assert why in reason


@posix_only
@pytest.mark.parametrize("variant", ["two-manifests", "no-index"])
def test_trivy_is_not_started_for_a_layout_whose_index_names_no_one_manifest(
    tmp_path, monkeypatch, variant
):
    root = _plain_root(tmp_path)
    if variant == "two-manifests":
        layout = _layout(root, digests=(ONE_MANIFEST, OTHER_MANIFEST))
    else:
        layout = _layout(root, with_index=False)
    locator = ImageLocator(oci_layout=layout)
    scanner = _scanner(tmp_path)
    expected = scanner._unsupported_image_shape_reason(locator)
    # Before any scan: a layout the check lets through would go on to start trivy.
    assert expected is not None

    result, started = _scan_image_without_a_tool(scanner, monkeypatch, locator)

    assert result is True
    assert started == []
    assert scanner._nothing_scanned_reason == expected


@posix_only
def test_control_a_layout_whose_index_lists_one_manifest_is_not_a_skip(tmp_path):
    layout = _layout(_plain_root(tmp_path), digests=(ONE_MANIFEST,))
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_layout=layout)

    assert payload_digest(locator) == (ONE_MANIFEST, "")
    assert scanner._unsupported_image_shape_reason(locator) is None
    assert scanner._image_not_scanned_reason(locator) is None


# --- the other locator shapes are not judged here -----------------------------------


def test_control_a_saved_archive_is_not_judged_by_its_path(tmp_path):
    archive = _archive(tmp_path / "jdoe@corp.example.com")
    scanner = _scanner(tmp_path)
    locator = ImageLocator(oci_archive=archive)

    assert scanner._unsupported_image_shape_reason(locator) is None
    argv, _results, _env = scanner._execute_image_scan(locator)
    assert f"--input={archive.absolute().as_posix()}" in argv


def test_control_a_reference_is_not_judged_by_this_check(tmp_path):
    scanner = _scanner(tmp_path)
    locator = ImageLocator(ref=IMAGE_REF)

    assert scanner._unsupported_image_shape_reason(locator) is None
