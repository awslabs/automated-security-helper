# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``ash scan``'s image options: one subject, gated before any work.

The CLI copy of the submission contract's exclusivity rules, refused with the
usage exit (5) before the workspace block, before any path default resolves
and before run_ash_scan starts, so a conflicting invocation does no work
first. The payload gate rows show the stat-level texts of
``utils/image_payload_refusals.py`` reaching the operator unchanged. The
pass-through row pins what the CLI hands run_ash_scan: the image options as
given and NO source_dir, which is how run_ash_scan's own exclusivity rule
reads an image scan.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

pytestmark = pytest.mark.unit

IMAGE_REF = "registry.example.com/team/app:1.2.3"


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    # EVERY ASH_* variable, not a named few: a PR pipeline exports
    # ASH_CHANGED_FILES_ONLY (an env-set scope the CLI refuses with an image,
    # which one row here pins), and any shell that exports one of those would
    # otherwise flip the positive rows to exit 5.
    import os

    for name in list(os.environ):
        if name.startswith("ASH_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(tmp_path)


def _scan(*options: str):
    return CliRunner().invoke(app, ["scan", *options])


class TestExclusivityIsRefusedBeforeAnyWork:
    def test_two_image_options_are_refused(self):
        result = _scan("fs", "--image", IMAGE_REF, "--image-archive", "image.tar")
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert "only one may be given" in result.output

    def test_an_image_beside_source_dir_names_the_flag(self, tmp_path):
        result = _scan("fs", "--image", IMAGE_REF, "--source-dir", str(tmp_path))
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        # The refusal's own clause, not the flag anywhere in the output: `scan fs`
        # prints the deprecation line of --source-dir before it refuses, and that
        # line names the flag whatever the refusal says.
        assert (
            "--image cannot be combined with --source-dir: one scan has one subject"
            in result.output
        ), result.output

    def test_an_image_beside_ash_source_dir_names_the_variable(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("ASH_SOURCE_DIR", str(tmp_path))
        result = _scan("fs", "--image", IMAGE_REF)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert (
            "--image cannot be combined with ASH_SOURCE_DIR (set in the "
            "environment): one scan has one subject" in result.output
        ), result.output

    @pytest.mark.parametrize(
        "image_options",
        [
            pytest.param(("--image", IMAGE_REF), id="image"),
            pytest.param(("--image-archive", "image.tar"), id="image-archive"),
            pytest.param(("--image-layout", "layout"), id="image-layout"),
        ],
    )
    def test_an_image_beside_the_path_names_the_path(self, tmp_path, image_options):
        # fs names the directory with its PATH argument, and the PATH reaches the
        # engine as the source_dir it refuses beside an image, so the engine's words
        # would name --source-dir, which nobody typed. The refusal names the PATH.
        with patch("automated_security_helper.cli.scan.run_ash_scan") as run:
            result = _scan("fs", str(tmp_path), *image_options)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert run.call_count == 0
        assert (
            f"{image_options[0]} cannot be combined with the PATH argument: "
            "one scan has one subject" in result.output
        ), result.output
        assert "cannot be combined with --source-dir" not in result.output

    def test_an_image_beside_the_path_and_ash_source_dir_names_the_path(
        self, tmp_path, monkeypatch
    ):
        # The PATH replaces ASH_SOURCE_DIR, so the variable is not the scan's other
        # subject: the refusal names the PATH that was typed, not the variable.
        monkeypatch.setenv("ASH_SOURCE_DIR", str(tmp_path))
        with patch("automated_security_helper.cli.scan.run_ash_scan") as run:
            result = _scan("fs", str(tmp_path), "--image", IMAGE_REF)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert run.call_count == 0
        assert (
            "--image cannot be combined with the PATH argument: one scan has one subject"
            in result.output
        ), result.output
        assert "cannot be combined with ASH_SOURCE_DIR" not in result.output

    def test_an_image_beside_a_workspace_is_refused(self, tmp_path):
        workspace = tmp_path / "dev.code-workspace"
        workspace.write_text('{"folders": [{"path": "."}]}', encoding="utf-8")
        result = _scan("--image", IMAGE_REF, "--workspace", str(workspace))
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert (
            "--image cannot be combined with --workspace: a workspace names "
            "directories, and one scan has one subject" in result.output
        ), result.output


class TestScopesAnImageScanCannotObeyAreRefused:
    """Each with its own reason: the git-history scopes (an image has none),
    saved results (nothing would be scanned) and a baseline (scoped to a
    scanned directory, keyed on digests no other image shares). The rules live
    in run_ash_scan's shared gate; the CLI loop exists for the wording, naming
    the flag as typed or the variable that set it."""

    @pytest.mark.parametrize(
        "image_options",
        [
            pytest.param(("--image", IMAGE_REF), id="image"),
            pytest.param(("--image-archive", "image.tar"), id="image-archive"),
            pytest.param(("--image-layout", "layout"), id="image-layout"),
        ],
    )
    @pytest.mark.parametrize(
        "other",
        [
            pytest.param(("--staged",), id="staged"),
            pytest.param(("--baseline", "base.json"), id="baseline"),
            pytest.param(("--use-existing",), id="use-existing"),
            pytest.param(("--changed-files-only",), id="changed-files-only"),
        ],
    )
    def test_each_is_refused_with_the_flag_named(self, image_options, other):
        result = _scan("fs", *image_options, *other)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert other[0] in result.output
        assert image_options[0] in result.output

    @pytest.mark.parametrize(
        "subject",
        [pytest.param(("fs",), id="fs"), pytest.param((), id="without-a-subject")],
    )
    def test_a_value_set_through_the_environment_names_the_variable(
        self, monkeypatch, subject
    ):
        # A PR pipeline exports ASH_CHANGED_FILES_ONLY; the operator never
        # typed the flag, so the refusal names what actually set it, as the
        # sibling env-aware refusals do.
        monkeypatch.setenv("ASH_CHANGED_FILES_ONLY", "true")
        with patch("automated_security_helper.cli.scan.run_ash_scan") as run:
            result = _scan(*subject, "--image", IMAGE_REF)
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert run.call_count == 0
        assert (
            "ASH_CHANGED_FILES_ONLY is set, and --changed-files-only cannot be "
            "combined with --image" in result.output
        ), result.output


class TestThePayloadGateReachesTheOperator:
    def test_a_missing_archive_shows_the_gate_text(self, tmp_path):
        missing = tmp_path / "absent.tar"
        result = _scan("fs", "--image-archive", str(missing))
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert f"Image archive does not exist: {missing}" in result.output

    def test_a_markerless_layout_shows_the_gate_text(self, tmp_path):
        bare = tmp_path / "layout"
        bare.mkdir()
        result = _scan("fs", "--image-layout", str(bare))
        assert result.exit_code == ASH_EXIT_USAGE_ERROR
        assert f"Image layout has no oci-layout marker file: {bare}" in result.output


class TestANonReferenceIsRefusedBeforeAnyWork:
    """``--image`` takes references only, checked by the one grammar.

    A path given as ``--image`` (``/etc``, ``../app``) reaches the scanner
    tools as text they read as a directory to catalog, so it is refused with
    the usage exit before run_ash_scan starts, in a list as well as alone.
    """

    @pytest.mark.parametrize(
        "subject",
        [pytest.param(("fs",), id="fs"), pytest.param((), id="without-a-subject")],
    )
    @pytest.mark.parametrize(
        "value",
        [
            pytest.param("/etc", id="absolute-path"),
            pytest.param("../app", id="relative-path"),
            pytest.param("-x", id="option"),
            pytest.param("Team/App", id="uppercase-path"),
            pytest.param(f"{IMAGE_REF},/etc", id="in-a-list"),
        ],
    )
    def test_the_value_is_refused_and_named(self, subject, value):
        with patch("automated_security_helper.cli.scan.run_ash_scan") as run:
            result = _scan(*subject, f"--image={value}")
        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert "not an image reference" in result.output
        assert run.call_count == 0


class TestAReferenceThatIsAlsoADirectoryIsStillTheImage:
    """``team/app`` is a valid image reference and also a relative path.

    syft and grype try their local sources first for a target that names none,
    so a reference handed over without its source would catalog ``./team/app``
    in place of the image. The CLI hands the reference on as the image, and the
    one translation (``utils/image_tool_targets``) gives every engine a scheme,
    or names the declared daemon's sources.
    """

    @pytest.mark.parametrize(
        "engine_value, remote_daemon, target, sources",
        [
            pytest.param("none", False, "registry:team/app", [], id="no-engine"),
            pytest.param("docker", False, "docker:team/app", [], id="docker"),
            pytest.param("podman", False, "podman:team/app", [], id="podman"),
            pytest.param(
                "docker",
                True,
                "team/app",
                ["docker", "registry"],
                id="declared-remote-docker",
            ),
            pytest.param(
                "podman",
                True,
                "team/app",
                ["podman", "registry"],
                id="declared-remote-podman",
            ),
        ],
    )
    def test_the_reference_reaches_the_tools_with_its_source_named(
        self, tmp_path, engine_value, remote_daemon, target, sources
    ):
        from automated_security_helper.core.asset import ImageLocator
        from automated_security_helper.core.container_engine import ContainerEngine
        from automated_security_helper.utils.image_tool_targets import (
            stereoscope_sources,
            stereoscope_target,
        )

        (tmp_path / "team" / "app").mkdir(parents=True)
        with patch("automated_security_helper.cli.scan.run_ash_scan") as run:
            result = _scan("fs", "--image", "team/app")
        assert result.exit_code == 0, result.output
        assert run.call_count == 1
        kwargs = run.call_args.kwargs
        assert kwargs["image"] == "team/app"
        assert kwargs["source_dir"] is None

        locator = ImageLocator(ref=kwargs["image"])
        engine = ContainerEngine(engine_value)
        assert (
            stereoscope_target(locator, engine, remote_daemon=remote_daemon) == target
        )
        assert (
            stereoscope_sources(locator, engine, remote_daemon=remote_daemon) == sources
        )


class TestWhatTheCliHandsRunAshScan:
    def test_an_image_scan_passes_the_ref_and_no_source_dir(self):
        with patch(
            # The module-dict binding _deferred reads first, which is the seam
            # cli/scan.py documents for a test's patch of `cli.scan.<name>`.
            "automated_security_helper.cli.scan.run_ash_scan",
        ) as run:
            result = _scan("fs", "--image", IMAGE_REF)
        assert result.exit_code == 0, result.output
        assert run.call_count == 1
        kwargs = run.call_args.kwargs
        assert kwargs["image"] == IMAGE_REF
        assert kwargs["image_archive"] is None
        assert kwargs["image_layout"] is None
        assert kwargs["source_dir"] is None

    def test_a_directory_scan_still_passes_its_source_dir(self, tmp_path):
        with patch(
            # The module-dict binding _deferred reads first, which is the seam
            # cli/scan.py documents for a test's patch of `cli.scan.<name>`.
            "automated_security_helper.cli.scan.run_ash_scan",
        ) as run:
            result = _scan("fs", str(tmp_path))
        assert result.exit_code == 0, result.output
        kwargs = run.call_args.kwargs
        assert kwargs["image"] is None
        assert kwargs["source_dir"] == str(tmp_path)
