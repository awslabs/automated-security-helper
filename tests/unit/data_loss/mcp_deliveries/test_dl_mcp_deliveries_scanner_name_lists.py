"""Scanner names a client lists: an exclusion that matches no scanner is named,
a list that matches only some is not refused, and a list that matches none is
refused rather than run as an empty scan.
"""

import pytest

from automated_security_helper.core.scanner_selection import (
    ScannerSelectionError,
    exclusions_matching_no_scanner,
    refuse_selection_matching_no_scanner,
)

pytestmark = pytest.mark.unit

REGISTERED = ["bandit", "detect-secrets", "grype"]


def test_a_misspelled_exclusion_is_named_and_the_others_are_not():
    assert exclusions_matching_no_scanner(
        ["bandit", "detect_secrets", "grype"], REGISTERED
    ) == ["detect_secrets"]


def test_exclusions_that_all_match_name_nothing():
    assert exclusions_matching_no_scanner(["bandit", "grype"], REGISTERED) == []


def test_a_partly_unresolvable_selection_is_not_refused():
    assert (
        refuse_selection_matching_no_scanner(["bandit", "banditt"], REGISTERED) is None
    )


def test_a_selection_that_matches_nothing_is_refused_naming_it():
    with pytest.raises(ScannerSelectionError) as excinfo:
        refuse_selection_matching_no_scanner(["banditt", "grype_"], REGISTERED)
    assert "None of the requested scanners exist: banditt, grype_" in str(excinfo.value)
