"""The refusals that protect a config chain stay loud: a URL, a NUL, a base
outside the config's directory and too many bases are each refused, and the
message names what was refused."""

import pytest

from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.constants import ASH_CONFIG_EXTENDS_MAX_FILES
from automated_security_helper.core.exceptions import (
    ASHConfigSourceError,
    ASHConfigValidationError,
)
from tests.unit.data_loss.dl_kit.dl_mutations import write_text
from tests.unit.data_loss.dl_kit.dl_oracle import assert_refusal

pytestmark = pytest.mark.unit

REFUSED = (ASHConfigValidationError, ASHConfigSourceError)
B = chr(92)


@pytest.fixture(autouse=True)
def _no_ash_config(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)


def _repo(tmp_path, text):
    repo = tmp_path / "repo"
    repo.mkdir()
    write_text(repo / ".ash.yaml", text)
    return repo


def test_a_url_base_is_refused(tmp_path):
    repo = _repo(tmp_path, "extends: https://example.invalid/base.yaml\n")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(excinfo, REFUSED, "looks like a URL")


def test_a_base_name_holding_a_nul_is_refused(tmp_path):
    repo = _repo(tmp_path, 'extends: "base' + B + '0.yaml"\n')

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(excinfo, REFUSED, "contains a NUL character")


def test_a_base_outside_the_config_directory_is_refused(tmp_path):
    write_text(tmp_path / "outside.yaml", "project_name: outside\n")
    repo = _repo(tmp_path, "extends: ../outside.yaml\n")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(
        excinfo,
        REFUSED,
        "which is outside the directory config bases must stay inside",
    )


def test_more_bases_than_the_limit_are_refused(tmp_path):
    count = ASH_CONFIG_EXTENDS_MAX_FILES + 1
    names = [f"base{number}.yaml" for number in range(count)]
    repo = _repo(tmp_path, "extends: [" + ", ".join(names) + "]\n")
    for name in names:
        write_text(repo / name, "fail_on_findings: false\n")

    with pytest.raises(REFUSED) as excinfo:
        resolve_config(source_dir=repo)

    assert_refusal(excinfo, REFUSED, "reads more than")
