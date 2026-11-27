"""A secret value shape the masker refuses is counted and named, never skipped silently.

The masker refuses a shape ASH did not write (a results file could otherwise
steer what gets masked); the refusal stays exactly as it is. What changes is
that the refusal is said: how many shapes were left out, and of what. The
warning holds no prefix, suffix or length.

The values are derived at import time, so this source holds no string a secret
scanner would report.
"""

import hashlib
import string

import pytest

from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.utils.secret_masking import (
    MAX_PROPAGATED_VALUE_LENGTH,
    MIN_PROPAGATED_VALUE_LENGTH,
    _mask_secret_value,
    mask_secret_shapes_in_text,
    secret_value_shape,
    shapes_of_secret_values,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
)

pytestmark = pytest.mark.unit


def _derived(label, length):
    alphabet = string.ascii_lowercase + string.digits
    digest = hashlib.sha256(label.encode()).digest()
    return "".join(alphabet[byte % len(alphabet)] for byte in digest)[:length]


V0, V1, V2 = (
    _derived(label, 16)
    for label in ("runstate-alpha", "runstate-beta", "runstate-gamma")
)
SHAPES = [secret_value_shape(value).model_dump() for value in (V0, V1, V2)]
TEXT = f"a={V0} b={V1} c={V2}"
MASKED_ALL = (
    f"a={_mask_secret_value(V0)} b={_mask_secret_value(V1)} c={_mask_secret_value(V2)}"
)
MASKED_AROUND_V1 = f"a={_mask_secret_value(V0)} b={V1} c={_mask_secret_value(V2)}"
LEFT_OUT = "Left 1 secret value shape out of the masking"


def _with_middle(middle):
    return [SHAPES[0], middle, SHAPES[2]]


def test_the_control_masks_every_token(capture):
    assert mask_secret_shapes_in_text(TEXT, SHAPES) == MASKED_ALL
    assert_no_ash_warning(capture)


FOREIGN = {"prefix": CANARY, "suffix": V1[-1:], "length": 16}

REFUSED = [
    pytest.param("not a shape", id="wrong-type"),
    pytest.param(
        {k: v for k, v in SHAPES[1].items() if k != "length"}, id="missing-field"
    ),
    pytest.param(dict(SHAPES[1], prefix=""), id="empty-field"),
    pytest.param(dict(SHAPES[1], spans_whitespace=CANARY), id="bad-enum"),
    pytest.param(
        {"prefix": V1[:1], "suffix": "", "length": MIN_PROPAGATED_VALUE_LENGTH - 1},
        id="out-of-range",
    ),
    pytest.param(
        {
            "prefix": V1[:2],
            "suffix": V1[-1:],
            "length": MAX_PROPAGATED_VALUE_LENGTH + 1,
        },
        id="oversized",
    ),
]


@pytest.mark.parametrize("middle", REFUSED)
def test_a_refused_shape_is_counted_and_named_and_the_others_still_mask(
    capture, middle
):
    out = mask_secret_shapes_in_text(TEXT, _with_middle(middle))
    assert out == MASKED_AROUND_V1
    assert_ash_warning_naming(capture, LEFT_OUT)
    assert_not_echoed(ash_messages(capture))


def test_an_unknown_member_of_a_shape_is_ignored_and_the_shape_is_used(capture):
    out = mask_secret_shapes_in_text(TEXT, _with_middle(dict(SHAPES[1], note="x")))
    assert out == MASKED_ALL
    assert_no_ash_warning(capture)


def test_a_shape_ash_did_not_write_is_refused_and_counted(capture):
    out = mask_secret_shapes_in_text(TEXT, _with_middle(FOREIGN))
    assert out == MASKED_AROUND_V1
    assert_ash_warning_naming(capture, "Left 1 secret value shape")
    assert_not_echoed(ash_messages(capture))


def test_a_results_file_whose_shape_is_refused_is_named_by_its_report_id(capture):
    results = AshAggregatedResults.model_validate(
        {
            "metadata": {"project_name": "demo"},
            "secret_value_shapes": _with_middle(FOREIGN),
        }
    )
    recorded = [shape.model_dump() for shape in results.secret_value_shapes]
    assert sorted(recorded, key=repr) == sorted([SHAPES[0], SHAPES[2]], key=repr)
    assert_ash_warning_naming(capture, results.metadata.report_id, LEFT_OUT)
    assert_not_echoed(ash_messages(capture))


def test_the_shape_ash_builds_for_a_value_over_the_limit_is_never_reported(capture):
    too_long = (V0 * 300)[: MAX_PROPAGATED_VALUE_LENGTH + 1]
    built = shapes_of_secret_values([V0, too_long])
    assert [shape.length for shape in built] == [len(V0)]
    out = mask_secret_shapes_in_text(TEXT, built)
    assert out == f"a={_mask_secret_value(V0)} b={V1} c={V2}"
    assert_no_ash_warning(capture)


def test_a_caller_named_source_is_named(capture):
    out = mask_secret_shapes_in_text(
        TEXT,
        [SHAPES[0], "not a shape", SHAPES[2]],
        source="shard-b/ash_aggregated_results.json",
    )
    assert out == MASKED_AROUND_V1
    assert_ash_warning_naming(capture, "shard-b/ash_aggregated_results.json")
