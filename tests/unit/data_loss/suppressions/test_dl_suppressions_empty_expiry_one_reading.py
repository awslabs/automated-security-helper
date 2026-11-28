"""An empty expiry is an unreadable date to both expiry readers, never no expiry."""

import pytest

from automated_security_helper.config.client_scanner_exclusions import _entry_expired
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.utils.suppression_matcher import _has_expired
from tests.unit.data_loss.dl_kit.dl_oracle import assert_ash_warning_naming

pytestmark = pytest.mark.unit

WHERE = "global_settings.ignore_paths[0]"


def _entry(expires):
    """An ignore path kept as a results file wrote it: the model keeps the value."""
    return IgnorePathWithReason(
        path="vendor/", reason="kept from a results file", expires="2099-12-31"
    ).model_copy(update={"expires": expires})


def test_an_empty_expiry_reads_the_same_in_both_readers(capture):
    entry = _entry("")
    matcher = _has_expired(entry, WHERE)
    client = _entry_expired(entry.expires)
    assert client == matcher, (
        "an empty expiry is no expiry to the client exclusions "
        "but an unreadable date to the suppression matcher"
    )
    assert matcher is True
    assert_ash_warning_naming(capture, WHERE, "Invalid expiration date format")


@pytest.mark.parametrize(
    "value,expired",
    [
        pytest.param(None, False, id="none"),
        pytest.param("   ", True, id="blank"),
        pytest.param("2000-01-01", True, id="past-date"),
        pytest.param("2999-12-31", False, id="future-date"),
        pytest.param("TBD", True, id="not-a-date"),
    ],
)
def test_an_expiry_both_readers_already_read_alike(value, expired):
    entry = _entry(value)
    assert _has_expired(entry, WHERE) is expired
    assert _entry_expired(entry.expires) is expired
