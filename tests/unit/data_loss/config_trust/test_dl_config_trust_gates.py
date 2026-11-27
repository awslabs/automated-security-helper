"""The trust gates for a scanned repository's config stay loud: a path the
repository names inside its own tree is refused, a path holding a NUL is
dropped by name, and the settings a repository may not choose are named when
they are ignored."""

import pytest

from automated_security_helper.config import path_trust
from automated_security_helper.config.resolve_config import resolve_config
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_text, yaml_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.utils.helpers import mark_git_checkout

pytestmark = pytest.mark.unit

KEY = "scanners.standin.options.config_file"


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)
    path_trust.reset_path_refusal_warnings()
    yield
    path_trust.reset_path_refusal_warnings()


def _repo(tmp_path, extra=None):
    repo = tmp_path / "repo"
    mark_git_checkout(repo)
    document = {
        "global_settings": {"severity_threshold": "LOW"},
        "scanners": {"bandit": {"options": {"confidence_level": "high"}}},
    }
    for key, value in (extra or {}).items():
        document[key] = value
    write_text(repo / ".ash.yaml", yaml_text(document))
    return repo


def _siblings_survive(config):
    assert config.global_settings.severity_threshold == "LOW"
    assert config.scanners.bandit.options.confidence_level == "high"


def test_empty_field_a_blank_path_is_none_and_silent(tmp_path, capture):
    repo = _repo(tmp_path)

    assert path_trust.honored_path("  ", source_dir=repo, key=KEY) is None
    assert_no_ash_warning(capture)


def test_bad_path_a_file_inside_the_scanned_tree_is_refused_by_name(tmp_path, capture):
    repo = _repo(tmp_path)
    write_text(repo / "rules.yaml", "x: 1\n")

    assert (
        path_trust.honored_path(str(repo / "rules.yaml"), source_dir=repo, key=KEY)
        is None
    )
    assert_ash_warning_naming(capture, KEY)


def test_bad_path_a_value_holding_a_nul_is_dropped_by_name_not_by_value(
    tmp_path, capture
):
    repo = _repo(tmp_path)

    value = "dl" + CANARY + chr(0) + "x"
    assert path_trust.honored_path(value, source_dir=repo, key=KEY) is None
    assert_ash_warning_naming(capture, KEY)
    assert_not_echoed(ash_messages(capture))


def test_control_a_repository_with_no_gated_setting_warns_of_nothing(tmp_path, capture):
    config = resolve_config(source_dir=_repo(tmp_path))

    _siblings_survive(config)
    assert_no_ash_warning(capture)


def test_wrong_type_a_repository_cannot_turn_on_the_s3_reporter(tmp_path, capture):
    repo = _repo(tmp_path, {"reporters": {"s3": {"enabled": "yes"}}})

    config = resolve_config(source_dir=repo)

    _siblings_survive(config)
    # The s3 section is a mapping in the segment's extras, not a typed field.
    assert config.get_plugin_config("reporter", "s3")["enabled"] is False
    assert_ash_warning_naming(capture, "reporters.s3")


def test_bad_path_a_repository_cannot_choose_the_s3_bucket(tmp_path, capture):
    repo = _repo(
        tmp_path, {"reporters": {"s3": {"options": {"bucket_name": "dl-bucket"}}}}
    )

    config = resolve_config(source_dir=repo)

    _siblings_survive(config)
    assert_ash_warning_naming(capture, "reporters.s3.options.bucket_name")
    assert "dl-bucket" not in " ".join(ash_messages(capture))
    section = config.get_plugin_config("reporter", "s3") or {}
    assert not (section.get("options") or {}).get("bucket_name")


def test_unknown_field_scan_settings_entries_a_repository_may_not_set_are_named(
    tmp_path, capture
):
    section = {
        "detect-secrets": {
            "options": {
                "scan_settings": {
                    "plugins_used": [
                        {"name": "AWSKeyDetector"},
                        {"path": "file://plugins/dl.py"},
                        {"name": "PrivateKeyDetector"},
                    ]
                }
            }
        }
    }
    repo = _repo(
        tmp_path,
        {"scanners": {**section, "bandit": {"options": {"confidence_level": "high"}}}},
    )

    config = resolve_config(source_dir=repo)

    _siblings_survive(config)
    # The two entries that name a detector stay, in order; the one that names a
    # file to import is dropped whole, not left in with its path removed.
    plugins = config.scanners.detect_secrets.options.scan_settings.plugins_used
    assert [entry.model_dump(exclude_none=True) for entry in plugins] == [
        {"name": "AWSKeyDetector"},
        {"name": "PrivateKeyDetector"},
    ]
    assert all(getattr(entry, "path", None) is None for entry in plugins)
    # The entry whose path names a file to import is the one named, by the
    # list's path; the file's own path and name are not in the text.
    record = assert_ash_warning_naming(
        capture,
        "Ignoring scanners.detect-secrets.options.",
        ".plugins_used[].path from",
    )
    assert "dl.py" not in record.getMessage()
