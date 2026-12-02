# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every text that describes trivy-repo's module fetch says what the fetch runs with.

With the operator's ``fetch_terraform_modules`` on, trivy fetches module sources with
no git configuration, credential helper, ssh agent or key, no prompt, no cloud
credentials from the environment or the home directory, and with the exclusion of
results found inside downloaded modules. So a module that needs credentials is not
fetched, and a misconfiguration found inside a downloaded module is not reported.
The option's description, the generated reference that carries it, the plugin's page
and its readme each say so, and none says the fetch uses the operator's own git
configuration or credentials.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    TrivyRepoScannerConfigOptions,
)

pytestmark = pytest.mark.unit

REPOSITORY = Path(__file__).resolve().parents[4]

NEEDS_CREDENTIALS = "a module that needs credentials is not fetched"
NOT_REPORTED = "misconfigurations found inside downloaded modules are not reported"
OPERATORS_OWN = "git configuration and credentials"


def _one_line(text: str) -> str:
    return " ".join(text.split()).lower()


def _page(path: str) -> str:
    return _one_line((REPOSITORY / path).read_text(encoding="utf-8"))


def _description() -> str:
    option = TrivyRepoScannerConfigOptions.model_fields["fetch_terraform_modules"]
    return _one_line(option.description)


PLACES = {
    "the option description": _description,
    "the scanners reference": lambda: _page("docs/content/reference/scanners.md"),
    "the trivy-repo page": lambda: _page(
        "docs/content/docs/plugins/alpha/trivy-plugin.md"
    ),
    "the plugin readme": lambda: _page(
        "automated_security_helper/plugin_modules/ash_trivy_plugins/README.md"
    ),
}


#: The names, not the pages: a failure here must not print a whole document.
@pytest.mark.parametrize("place", sorted(PLACES))
def test_every_place_says_a_module_that_needs_credentials_is_not_fetched(place):
    says_it = NEEDS_CREDENTIALS in PLACES[place]()

    assert says_it, f"{place} does not say {NEEDS_CREDENTIALS!r}"


@pytest.mark.parametrize("place", sorted(PLACES))
def test_every_place_says_a_misconfiguration_in_a_downloaded_module_is_not_reported(
    place,
):
    says_it = NOT_REPORTED in PLACES[place]()

    assert says_it, f"{place} does not say {NOT_REPORTED!r}"


@pytest.mark.parametrize("place", sorted(PLACES))
def test_no_place_says_the_fetch_uses_the_operators_git_credentials(place):
    says_it = OPERATORS_OWN in PLACES[place]()

    assert not says_it, f"{place} says {OPERATORS_OWN!r}"
