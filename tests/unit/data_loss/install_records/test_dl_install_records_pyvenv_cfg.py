"""A virtualenv whose pyvenv.cfg names no readable Python version is refused, not guessed.

The version is read as text; the interpreter of the environment is never run. The
five-part version_info that virtualenv writes (3.12.1.final.0) is read as written
and judged against an interpreter request in its PEP 440 form (3.12.1).
"""

from __future__ import annotations

import pytest

from automated_security_helper.utils.install_providers import (
    pyvenv_cfg_version,
    request_satisfied,
)
from automated_security_helper.utils.subprocess_utils import ALLOW_IN_TREE_TOOLS_ENV
from tests.unit.cli.dependencies_install_support import build_scene, run_install
from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    oversized_text,
    write_bytes,
    write_text,
)

pytestmark = pytest.mark.unit

_CONFIG = "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.12.1\n"


def _venv(tmp_path, text=_CONFIG, name="venv"):
    venv = tmp_path / name
    venv.mkdir(exist_ok=True)
    write_text(venv / "pyvenv.cfg", text)
    return venv


def test_a_pyvenv_cfg_as_written_reads_its_version(tmp_path):
    assert pyvenv_cfg_version(_venv(tmp_path)) == "3.12.1"


def test_the_version_info_spelling_that_uv_writes_is_read(tmp_path):
    venv = _venv(tmp_path, "home = /usr/bin\nversion_info = 3.12.1\n")

    assert pyvenv_cfg_version(venv) == "3.12.1"


def test_a_pre_release_version_info_is_read_as_written(tmp_path):
    venv = _venv(tmp_path, "home = /usr/bin\nversion_info = 3.13.0rc2\n")

    assert pyvenv_cfg_version(venv) == "3.13.0rc2"


def test_version_info_is_read_before_a_version_that_disagrees_with_it(tmp_path):
    venv = _venv(tmp_path, "home = /usr/bin\nversion = 3.11.0\nversion_info = 3.12.1\n")

    assert pyvenv_cfg_version(venv) == "3.12.1"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            _CONFIG + "version_info = abc\n",
            None,
            id="wrong-type",
        ),
        pytest.param("home = /usr/bin\n", None, id="missing-field"),
        pytest.param("home = /usr/bin\nversion =\n", None, id="empty-field"),
        pytest.param("home = /usr/bin\nversion = 3\n", None, id="out-of-range"),
        pytest.param(
            "version = 3.11.0\nversion = 3.12.1\n", "3.12.1", id="repeated-key"
        ),
        pytest.param(
            "# " + oversized_text(65536) + "\nversion = 3.12.1\n",
            None,
            id="oversized",
        ),
    ],
)
def test_a_pyvenv_cfg_out_of_spec_reads_as_the_documented_rule_says(
    tmp_path, text, expected
):
    assert pyvenv_cfg_version(_venv(tmp_path, text)) == expected


def test_a_bad_byte_in_another_line_does_not_hide_the_version(tmp_path):
    venv = tmp_path / "venv"
    venv.mkdir()
    write_bytes(
        venv / "pyvenv.cfg",
        b"home = /usr/" + UNDECODABLE_UTF8 + b"bin\nversion = 3.12.1\n",
    )

    assert pyvenv_cfg_version(venv) == "3.12.1"


def test_no_pyvenv_cfg_reads_as_no_version(tmp_path):
    (tmp_path / "venv").mkdir()

    assert pyvenv_cfg_version(tmp_path / "venv") is None


# ------------------------------------------------ virtualenv's five-part version


def _venv_with_version_info(tmp_path, spelling):
    return _venv(tmp_path, f"home = /usr/bin\nversion_info = {spelling}\n")


@pytest.mark.parametrize(
    "spelling",
    [
        pytest.param("3.12.1.final.0", id="final"),
        pytest.param("3.13.0.candidate.2", id="candidate"),
    ],
)
def test_the_five_part_version_info_that_virtualenv_writes_is_read_as_written(
    tmp_path, spelling
):
    venv = _venv_with_version_info(tmp_path, spelling)

    assert pyvenv_cfg_version(venv) == spelling


@pytest.mark.parametrize(
    ("spelling", "request_text", "expected"),
    [
        pytest.param(
            "3.12.1.final.0",
            ">=3.10,<3.14",
            True,
            id="final-in-range",
        ),
        pytest.param(
            "3.12.1.final.0",
            ">=3.10,<3.12",
            False,
            id="final-past-range",
        ),
        pytest.param(
            "3.13.0.candidate.2",
            ">=3.13",
            False,
            id="candidate-before-its-final",
        ),
        pytest.param(
            "3.13.0.candidate.2",
            ">=3.13.0rc1",
            True,
            id="candidate-after-an-earlier-one",
        ),
        pytest.param(
            "3.14.0.beta.1",
            ">=3.14.0b1",
            True,
            id="beta-at-its-own-level",
        ),
        pytest.param(
            "3.14.0.beta.1",
            ">=3.14.0b2",
            False,
            id="beta-before-a-later-one",
        ),
        pytest.param(
            "3.14.0.alpha.3",
            ">=3.14.0a3",
            True,
            id="alpha-at-its-own-level",
        ),
        pytest.param(
            "3.14.0.alpha.3",
            ">3.14.0a3",
            False,
            id="alpha-is-not-above-itself",
        ),
    ],
)
def test_a_specifier_is_judged_against_the_five_part_version_virtualenv_writes(
    tmp_path, spelling, request_text, expected
):
    version = pyvenv_cfg_version(_venv_with_version_info(tmp_path, spelling))

    answer = request_satisfied(request_text, version)
    assert answer is expected, f"{request_text} against {version} answered {answer}"


@pytest.mark.parametrize(
    ("request_text", "version", "expected"),
    [
        pytest.param("3.12", "3.12.1.final.0", True, id="final-by-minor"),
        pytest.param("3.12.1", "3.12.1.final.0", True, id="final-by-micro"),
        pytest.param("3.13.0", "3.13.0.candidate.2", True, id="candidate-by-micro"),
        pytest.param("3.11", "3.12.1.final.0", False, id="another-minor"),
    ],
)
def test_a_bare_version_request_is_compared_with_the_text_as_it_is_given(
    request_text, version, expected
):
    assert request_satisfied(request_text, version) is expected


@pytest.mark.parametrize(
    "version",
    [
        pytest.param("3.12.1.final", id="no-serial"),
        pytest.param("3.12.1.final.0.1", id="extra-part"),
        pytest.param("3.12.1.release.0", id="unknown-level"),
        pytest.param("3.12.final.0", id="no-micro"),
    ],
)
def test_text_that_is_not_the_five_part_spelling_is_still_not_judged(version):
    assert request_satisfied(">=3.10", version) is None


# ------------------------------------------------------------ through the command


@pytest.fixture
def src_tree(tmp_path):
    tree = tmp_path / "src-tree"
    tree.mkdir()
    return tree


def test_the_command_refuses_a_virtualenv_that_records_no_version(
    tmp_path, monkeypatch, src_tree
):
    scene = build_scene(monkeypatch, tmp_path)
    monkeypatch.chdir(src_tree)
    venv = _venv(tmp_path, "home = /usr/bin\n")

    run_install(scene, monkeypatch, tmp_path, "--virtualenv-path", str(venv))

    text = " ".join(scene.text.split())
    assert scene.result.exit_code == 3, text
    assert "records no readable Python version" in text, text
    assert scene.calls == [], scene.calls


def test_the_command_refuses_a_virtualenv_inside_the_scanned_tree(
    tmp_path, monkeypatch, src_tree
):
    monkeypatch.delenv(ALLOW_IN_TREE_TOOLS_ENV, raising=False)
    scene = build_scene(monkeypatch, tmp_path)
    monkeypatch.chdir(src_tree)
    venv = _venv(src_tree, _CONFIG, name="inside")

    run_install(scene, monkeypatch, tmp_path, "--virtualenv-path", str(venv))

    text = " ".join(scene.text.split())
    assert scene.result.exit_code == 3, text
    assert "inside the scanned source tree" in text, text
    assert scene.calls == [], scene.calls


def test_the_command_goes_on_with_a_five_part_version_that_meets_the_request(
    tmp_path, monkeypatch, src_tree
):
    scene = build_scene(
        monkeypatch, tmp_path, find_on_path=lambda cmd: f"/venv/bin/{cmd}"
    )
    monkeypatch.chdir(src_tree)
    monkeypatch.delenv(ALLOW_IN_TREE_TOOLS_ENV, raising=False)
    venv = _venv_with_version_info(tmp_path, "3.12.1.final.0")

    run_install(scene, monkeypatch, tmp_path, "--virtualenv-path", str(venv))

    text = " ".join(scene.text.split())
    assert "cannot be judged" not in text, text
    assert scene.result.exit_code == 0, text
    assert [c[:2] for c in scene.argvs] == [["uv", "pip"]], scene.argvs


def test_the_command_names_a_five_part_version_that_does_not_meet_the_request(
    tmp_path, monkeypatch, src_tree
):
    scene = build_scene(
        monkeypatch, tmp_path, find_on_path=lambda cmd: f"/venv/bin/{cmd}"
    )
    monkeypatch.chdir(src_tree)
    monkeypatch.delenv(ALLOW_IN_TREE_TOOLS_ENV, raising=False)
    venv = _venv_with_version_info(tmp_path, "3.9.18.final.0")

    run_install(scene, monkeypatch, tmp_path, "--virtualenv-path", str(venv))

    text = " ".join(scene.text.split())
    assert scene.result.exit_code == 1, text
    assert "checkov needs Python >=3.10,<3.14" in text, text
    assert "does not meet the Python 3.9.18.final.0 of the virtualenv" in text, text
    assert scene.calls == [], scene.calls
