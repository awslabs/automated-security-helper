# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Whether a tier is alpha or deprecated is the registry's to say.

``plugin_manifests.is_alpha`` and ``plugin_manifests.is_deprecated`` are what
``.github/scripts/alpha-doctest-installs.py`` and ``scripts/_install_routes.py`` ask
in place of comparing a tier with a ``PluginTier`` member themselves
(``tests/unit/test_enablement_is_read_in_few_places.py`` allows that comparison in
its four admitted files only). Each answers for exactly one tier, and for the
shipped manifests each agrees with the tier the manifest declares.
"""

from __future__ import annotations

import pytest

from automated_security_helper import plugin_manifests
from automated_security_helper.base.plugin_manifest import PluginTier

pytestmark = pytest.mark.unit


def test_exactly_one_tier_answers_alpha() -> None:
    alpha = [tier for tier in PluginTier if plugin_manifests.is_alpha(tier)]
    assert alpha == [PluginTier.ALPHA]


def test_exactly_one_tier_answers_deprecated() -> None:
    deprecated = [tier for tier in PluginTier if plugin_manifests.is_deprecated(tier)]
    assert deprecated == [PluginTier.DEPRECATED]


def test_the_predicates_agree_with_the_tier_every_shipped_manifest_declares() -> None:
    manifests = plugin_manifests.scanner_manifests()
    assert any(plugin_manifests.is_alpha(m.tier) for m in manifests), (
        "no shipped manifest is alpha, so this checks nothing in that direction"
    )
    for manifest in manifests:
        tier = manifest.tier
        assert plugin_manifests.is_alpha(tier) is (tier is PluginTier.ALPHA)
        assert plugin_manifests.is_deprecated(tier) is (tier is PluginTier.DEPRECATED)
