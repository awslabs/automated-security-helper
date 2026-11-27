"""``ash dependencies install`` names an unreadable forced-binaries record and never erases it.

The real command runs in-process with one fake scanner and a recording runner:
nothing is installed or run, and the tool files are only hashed.
"""

from __future__ import annotations

import pytest

from automated_security_helper.utils.install_providers import (
    forced_binaries_record_path,
    read_forced_binaries,
)
from tests.unit.cli.dependencies_install_support import build_scene, run_install
from tests.unit.data_loss.dl_kit.dl_mutations import (
    cut_inside,
    json_text,
    with_value_at,
    write_bytes,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_bytes_unchanged
from tests.unit.data_loss.install_records.dl_install_records import (
    tool_files,
    write_record,
)

pytestmark = pytest.mark.unit

_NAMES = ("checkov", "semgrep", "trivy", "grype")


@pytest.fixture
def src_tree(tmp_path):
    """The working directory the command treats as the scanned tree."""
    tree = tmp_path / "src-tree"
    tree.mkdir()
    return tree


def _scene(monkeypatch, tmp_path, src_tree, **kwargs):
    scene = build_scene(monkeypatch, tmp_path, **kwargs)
    monkeypatch.chdir(src_tree)
    return scene


def _recorded(tmp_path):
    """Three recorded tools under the home the scene set, and a fourth to force."""
    tools = tool_files(tmp_path, _NAMES)
    path, document = write_record({k: tools[k] for k in _NAMES[:3]})
    return tools, path, document


def _text(scene) -> str:
    return " ".join(scene.text.split())


def test_a_forcing_run_over_a_truncated_record_names_it_and_keeps_its_bytes(
    tmp_path, monkeypatch, src_tree
):
    scene = _scene(monkeypatch, tmp_path, src_tree, name="grype", command="grype")
    tools, path, document = _recorded(tmp_path)
    write_bytes(path, cut_inside(json_text(document), '"trivy"').encode("utf-8"))
    before = path.read_bytes()

    run_install(
        scene, monkeypatch, tmp_path, "--binary-path", f"grype={tools['grype']}"
    )

    text = _text(scene)
    assert scene.result.exit_code == 0, scene.text
    assert "Not using any recorded forced binary" in text, text
    assert "it is not a complete JSON document" in text, text
    kept = sorted(path.parent.glob(path.name + ".unreadable-*"))
    assert len(kept) == 1, kept
    assert_bytes_unchanged(kept[0], before)
    assert set(read_forced_binaries()) == {"grype"}


def test_a_run_with_no_flag_over_a_truncated_record_names_it_and_writes_nothing(
    tmp_path, monkeypatch, src_tree
):
    scene = _scene(monkeypatch, tmp_path, src_tree, name="grype", command="grype")
    tools, path, document = _recorded(tmp_path)
    write_bytes(path, cut_inside(json_text(document), '"trivy"').encode("utf-8"))
    before = path.read_bytes()

    run_install(scene, monkeypatch, tmp_path)

    text = _text(scene)
    assert "Not using any recorded forced binary" in text, text
    assert "it is not a complete JSON document" in text, text
    assert_bytes_unchanged(forced_binaries_record_path(), before)
    assert not list(path.parent.glob(path.name + ".unreadable-*"))


def test_an_entry_that_cannot_be_used_is_named_with_its_reason(
    tmp_path, monkeypatch, src_tree
):
    scene = _scene(monkeypatch, tmp_path, src_tree, name="semgrep", command="semgrep")
    tools, path, document = _recorded(tmp_path)
    write_bytes(
        path,
        json_text(with_value_at(document, "/binaries/semgrep/sha256", 123)).encode(
            "utf-8"
        ),
    )

    run_install(scene, monkeypatch, tmp_path)

    text = _text(scene)
    assert "Ignoring the recorded forced binary for semgrep: its entry in" in text, text
    assert "has no sha256" in text, text


def test_an_entry_whose_path_holds_a_nul_is_named_and_the_command_goes_on(
    tmp_path, monkeypatch, src_tree
):
    scene = _scene(monkeypatch, tmp_path, src_tree, name="semgrep", command="semgrep")
    tools, path, document = _recorded(tmp_path)
    nul_path = str(tools["semgrep"]) + chr(0)
    damaged = json_text(with_value_at(document, "/binaries/semgrep/path", nul_path))
    write_bytes(path, damaged.encode("utf-8"))

    run_install(scene, monkeypatch, tmp_path)

    text = _text(scene)
    raised = scene.result.exception
    assert raised is None or isinstance(raised, SystemExit), repr(raised)
    assert "Ignoring the recorded forced binary for semgrep: its entry in" in text, text
    assert "names a path this system cannot open" in text, text
