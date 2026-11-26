"""One installed distribution whose metadata cannot be read must not empty the
scanner discovery silently.

The discovery reads every installed distribution through the metadata backport.
A read that fails as a whole falls back to an empty set (the documented,
non-fatal rule); the loss it causes is now said aloud, once, without echoing
what the error carried.
"""

import pytest

from automated_security_helper.core.scanner_inventory import (
    _discover_external_scanner_plugin_packages,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, UNDECODABLE_UTF8
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
    ash_messages,
)

pytestmark = pytest.mark.unit

PREFIX = "automated_security_helper.plugin_modules."
GOOD = {
    "ash_alpha_plugins": ["ash_alpha_plugins"],
    "ash_beta_plugins": ["ash_beta_plugins"],
    "ash_gamma_plugins": ["ash_gamma_plugins"],
    "requests": ["requests"],
}
ALL_THREE = [
    PREFIX + "ash_alpha_plugins",
    PREFIX + "ash_beta_plugins",
    PREFIX + "ash_gamma_plugins",
]


def _stand_in(monkeypatch, outcome):
    import importlib_metadata

    def packages_distributions():
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(
        importlib_metadata, "packages_distributions", packages_distributions
    )


def test_the_control_finds_every_plugin_distribution(monkeypatch, capture):
    _stand_in(monkeypatch, GOOD)
    found = _discover_external_scanner_plugin_packages()
    assert_siblings_survive(ALL_THREE, found, bad_index=None)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(TypeError(CANARY), id="wrong-type"),
        pytest.param(KeyError(CANARY), id="missing-field"),
        pytest.param(PermissionError(13, "Permission denied", CANARY), id="bad-path"),
        pytest.param(
            UnicodeDecodeError("utf-8", UNDECODABLE_UTF8, 0, 1, CANARY),
            id="undecodable-bytes",
        ),
    ],
)
def test_a_metadata_read_that_fails_keeps_the_fallback_and_says_so(
    monkeypatch, capture, error
):
    _stand_in(monkeypatch, error)
    found = _discover_external_scanner_plugin_packages()
    assert found == []
    assert_ash_warning_naming(
        capture,
        "installed distributions' metadata",
        "left out",
        type(error).__name__,
    )
    assert_not_echoed(ash_messages(capture))


def test_a_distribution_with_no_usable_name_is_no_plugin_distribution(
    monkeypatch,
):
    mapping = dict(GOOD)
    mapping["ash_alpha_plugins"] = [None]
    mapping["fifth"] = [""]
    _stand_in(monkeypatch, mapping)
    found = _discover_external_scanner_plugin_packages()
    assert_siblings_survive(ALL_THREE, found, bad_index=0)


def test_a_name_outside_the_plugin_rule_is_not_a_plugin_distribution(monkeypatch):
    mapping = dict(GOOD)
    mapping["ash_beta_plugins"] = ["ash_beta_plugin"]
    _stand_in(monkeypatch, mapping)
    found = _discover_external_scanner_plugin_packages()
    assert_siblings_survive(ALL_THREE, found, bad_index=1)


def test_a_top_level_name_given_by_two_distributions_is_listed_once(monkeypatch):
    mapping = dict(GOOD)
    mapping["ash_beta_plugins"] = ["ash_beta_plugins", "ash_beta_plugins"]
    _stand_in(monkeypatch, mapping)
    found = _discover_external_scanner_plugin_packages()
    assert_siblings_survive(ALL_THREE, found, bad_index=None)
