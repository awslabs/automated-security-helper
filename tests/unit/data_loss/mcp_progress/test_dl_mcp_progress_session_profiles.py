"""A profile that is out of spec stops startup by name and installs nothing.

Three profiles are registered together. One bad profile refuses the whole set
with the profile's name, and the registry stays empty, so the server never
starts with part of what the operator asked for.
"""

import pytest

from automated_security_helper.cli.mcp.profile_registry import (
    ProfileRegistryError,
    clear_profile_registry,
    get_profile_registry,
    register_profiles,
)
from automated_security_helper.core.constants import ASH_CONFIG_MAX_FILE_BYTES
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    write_bytes,
    write_text,
)

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    clear_profile_registry()
    monkeypatch.delenv("ASH_MCP_ALLOWED_ROOTS", raising=False)
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "workspaces"))
    (tmp_path / "profiles").mkdir()
    yield
    clear_profile_registry()


def profile_files(tmp_path):
    files = {}
    for name in ("alpha", "beta", "gamma"):
        path = tmp_path / "profiles" / f"{name}.yaml"
        write_text(path, f"project_name: {name}\n")
        files[name] = path
    return files


def specs_with(files, beta_spec=None):
    return [
        f"alpha={files['alpha']}",
        beta_spec if beta_spec is not None else f"beta={files['beta']}",
        f"gamma={files['gamma']}",
    ]


def assert_refused(specs, *needles, name_needle="'beta'"):
    with pytest.raises(ProfileRegistryError) as refusal:
        register_profiles(specs)
    text = str(refusal.value)
    assert name_needle in text, text
    for needle in needles:
        assert needle in text, text
    assert CANARY not in text
    assert get_profile_registry() == {}
    return text


def test_the_control_registers_all_three(tmp_path):
    registry = register_profiles(specs_with(profile_files(tmp_path)))
    assert set(registry) == {"alpha", "beta", "gamma"}


def test_a_profile_of_the_wrong_type_is_refused(tmp_path):
    files = profile_files(tmp_path)
    write_text(files["beta"], "project_name: [" + CANARY + "]\n")
    assert_refused(specs_with(files), "failed to load")


def test_a_spec_with_no_path_is_refused(tmp_path):
    files = profile_files(tmp_path)
    assert_refused(
        specs_with(files, "beta="),
        "missing path after '='",
        name_needle="'beta='",
    )


def test_a_spec_with_no_name_is_refused(tmp_path):
    files = profile_files(tmp_path)
    with pytest.raises(ProfileRegistryError) as refusal:
        register_profiles(specs_with(files, "=" + str(files["beta"])))
    assert "missing name before '='" in str(refusal.value)
    assert get_profile_registry() == {}


def test_a_threshold_that_is_no_level_is_refused(tmp_path):
    files = profile_files(tmp_path)
    write_text(files["beta"], "global_settings:\n  severity_threshold: HIHG\n")
    assert_refused(specs_with(files), "failed to load")


def test_a_spec_that_points_at_a_missing_file_is_refused(tmp_path):
    files = profile_files(tmp_path)
    ghost = tmp_path / "profiles" / "ghost.yaml"
    assert_refused(specs_with(files, f"beta={ghost}"), "points at missing file")


def test_a_profile_over_the_size_bound_is_refused_by_name(tmp_path):
    """The read stops at the bound, so the file's text is never parsed; CANARY
    sits in the first line to show the refusal does not quote the file."""
    files = profile_files(tmp_path)
    padding = "#" * (ASH_CONFIG_MAX_FILE_BYTES + 1)
    write_text(files["beta"], "project_name: beta\n# " + CANARY + "\n" + padding + "\n")
    assert_refused(
        specs_with(files),
        "failed to load",
        f"is larger than {ASH_CONFIG_MAX_FILE_BYTES} bytes",
    )


def test_a_profile_with_an_escaped_lone_surrogate_is_refused_by_name(tmp_path):
    """PyYAML's scanner turns the escape into the lone surrogate itself, and the
    profile is refused by name; CANARY rides inside the value to show that it is
    not repeated."""
    files = profile_files(tmp_path)
    write_text(files["beta"], 'project_name: "beta' + CANARY + chr(92) + 'ud800"\n')
    assert_refused(specs_with(files))


def test_a_profile_that_is_not_utf_8_is_refused_by_file_name(tmp_path):
    files = profile_files(tmp_path)
    write_bytes(files["beta"], b"project_name: beta" + UNDECODABLE_UTF8 + b"\n")
    assert_refused(specs_with(files), str(files["beta"]))


def test_a_name_given_twice_is_refused(tmp_path):
    files = profile_files(tmp_path)
    with pytest.raises(ProfileRegistryError) as refusal:
        register_profiles(specs_with(files, f"alpha={files['beta']}"))
    assert "duplicate --profile name 'alpha'" in str(refusal.value)
    assert get_profile_registry() == {}


def test_a_profile_cut_inside_a_quoted_scalar_is_refused(tmp_path):
    files = profile_files(tmp_path)
    write_text(files["beta"], 'project_name: "beta\n')
    assert_refused(specs_with(files))


def test_an_unknown_top_level_field_is_refused_by_name(tmp_path):
    files = profile_files(tmp_path)
    write_text(files["beta"], "project_name: beta\nbogus_key: 1\n")
    assert_refused(specs_with(files), "unknown top-level field(s)", "bogus_key")


def test_a_profile_inside_a_git_checkout_under_a_scan_root_is_refused(
    tmp_path, monkeypatch
):
    allowed = tmp_path / "allowed"
    checkout = allowed / "checkout"
    (checkout / ".git").mkdir(parents=True)
    monkeypatch.setenv("ASH_MCP_ALLOWED_ROOTS", str(allowed))
    files = profile_files(tmp_path)
    inside = write_text(checkout / ".ash.yaml", "project_name: beta\n")
    assert_refused(specs_with(files, f"beta={inside}"), "git checkout")
