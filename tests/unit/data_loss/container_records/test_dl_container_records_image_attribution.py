"""Image attribution on results: a run digest the tool wrote badly is not used (pins)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from automated_security_helper.core.asset import ImageLocator
from automated_security_helper.schemas.sarif_schema_model import PropertyBag
from automated_security_helper.utils.finding_identity import (
    IMAGE_DIGEST_PROPERTY,
    IMAGE_REF_PROPERTY,
)
from automated_security_helper.utils.image_attribution import mark_image_results

pytestmark = pytest.mark.unit

REF = "registry.example.test/team/app:1"
LOCATOR_DIGEST = "sha256:" + "c" * 64


def _image() -> ImageLocator:
    return ImageLocator(ref=REF, resolved_digest=LOCATOR_DIGEST)


def _report(properties):
    results = [
        SimpleNamespace(properties=None),
        SimpleNamespace(properties=PropertyBag()),
        SimpleNamespace(properties=PropertyBag()),
    ]
    return SimpleNamespace(
        runs=[SimpleNamespace(properties=properties, results=results)]
    )


def _marked(properties):
    image = _image()
    report = _report(properties)

    count = mark_image_results(report, image)
    results = report.runs[0].results

    assert count == 3
    for result in results:
        assert getattr(result.properties, IMAGE_REF_PROPERTY) == image.shown()
    return [getattr(result.properties, IMAGE_DIGEST_PROPERTY) for result in results]


@pytest.mark.parametrize(
    "properties",
    [
        SimpleNamespace(imageID=5),
        None,
        SimpleNamespace(imageID="sha256:" + "C" * 64),
        SimpleNamespace(imageID="sha512:" + "d" * 128),
    ],
    ids=["id-number", "no-properties", "upper-case-hex", "other-algorithm"],
)
def test_a_run_digest_that_is_not_one_falls_back_to_the_locators(properties):
    digests = _marked(properties)

    assert digests == [LOCATOR_DIGEST] * 3


def test_the_image_id_wins_over_the_repo_digests():
    properties = SimpleNamespace(
        imageID="sha256:" + "e" * 64, repoDigests=["x@sha256:" + "f" * 64]
    )

    digests = _marked(properties)

    assert digests == ["sha256:" + "e" * 64] * 3


def test_the_first_valid_repo_digest_is_used():
    properties = SimpleNamespace(
        repoDigests=["x@bad", "x@sha256:" + "f" * 64, "x@sha256:" + "1" * 64]
    )

    digests = _marked(properties)

    assert digests == ["sha256:" + "f" * 64] * 3


def test_a_valid_image_id_beats_the_locators_digest():
    digests = _marked(SimpleNamespace(imageID="sha256:" + "e" * 64))

    assert digests == ["sha256:" + "e" * 64] * 3
