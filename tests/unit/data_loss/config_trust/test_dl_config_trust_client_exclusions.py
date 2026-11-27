"""A client-delivered scanner exclusion list is moved out of the scanner's own
options and recorded entry by entry; an expired entry is named, and the entries
around it survive."""

from pathlib import Path

import pytest

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.client_scanner_exclusions import (
    strip_client_scanner_exclusions,
)
from automated_security_helper.models.core import IgnorePathWithReason

pytestmark = pytest.mark.unit

AshConfig.model_rebuild()


def _config(middle):
    config = AshConfig()
    config.scanners.bandit.options.excluded_paths = [
        IgnorePathWithReason(path="a", reason="r"),
        middle,
        IgnorePathWithReason(path="c", reason="r"),
    ]
    return config


def _strip(config, tmp_path):
    documents = {
        tmp_path / "operator" / "ash.yaml": {},
        tmp_path / "c.yaml": {},
    }
    return strip_client_scanner_exclusions(
        config,
        documents,
        AshConfig(),
        source_dir=tmp_path,
        scanned_root=tmp_path,
        is_delivered=lambda path: Path(path) == tmp_path / "c.yaml",
    )


def test_control_every_delivered_entry_is_moved_and_recorded(tmp_path):
    config = _config(IgnorePathWithReason(path="b", reason="r"))

    _strip(config, tmp_path)

    assert config.scanners.bandit.options.excluded_paths == []
    assert [item.pattern for item in config._client_scanner_exclusions] == [
        "a",
        "b",
        "c",
    ]


def test_out_of_range_an_expired_entry_is_named_and_its_neighbors_survive(tmp_path):
    config = _config(
        IgnorePathWithReason(path="b", reason="r", expiration="2000-01-01")
    )

    _strip(config, tmp_path)

    assert config.scanners.bandit.options.excluded_paths == []
    assert [item.pattern for item in config._client_scanner_exclusions] == ["a", "c"]
    assert any(
        "'b'" in warning and "expired" in warning
        for warning in config._resolution_warnings
    ), config._resolution_warnings
