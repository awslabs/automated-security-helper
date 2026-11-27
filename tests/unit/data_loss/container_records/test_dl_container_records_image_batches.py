"""Image lists and batches: refusals and stops that stay loud (pins)."""

from __future__ import annotations

from pathlib import Path

import pytest

from automated_security_helper.utils import image_batch
from automated_security_helper.utils.image_batch import (
    ImageListRefused,
    run_image_batch,
    split_image_arguments,
)

pytestmark = pytest.mark.unit


def _batch(images, tmp_path, plan):
    """Run a batch whose per-image behavior is *plan*: name -> exception or None."""
    calls = []
    said = []

    def run_one(reference, report_dir):
        calls.append(reference)
        failure = plan.get(reference)
        if failure is not None:
            raise failure

    result = run_image_batch(images, tmp_path, run_one, say=said.append)
    return result, calls, said


@pytest.mark.parametrize(
    "values", [["a", "b,,c"], [","], [""]], ids=["gap", "comma", "empty"]
)
def test_an_empty_piece_is_refused(values):
    with pytest.raises(ImageListRefused) as excinfo:
        split_image_arguments(values)

    assert "empty image reference" in str(excinfo.value)


def test_a_name_given_twice_is_refused():
    with pytest.raises(ImageListRefused) as excinfo:
        split_image_arguments(["img-alpha", "img-beta,img-alpha"])

    message = str(excinfo.value)
    assert "--image names img-alpha more than once" in message
    assert "img-beta" not in message


def test_a_list_is_split_and_trimmed():
    images = split_image_arguments(["a", "b, c"])

    assert images == ["a", "b", "c"]


def test_a_stop_code_ends_the_batch_and_names_the_rest(tmp_path):
    (aggregate, codes), calls, said = _batch(
        ["a", "b", "c"], tmp_path, {"b": SystemExit(3)}
    )

    assert codes == {"a": 0, "b": 3}
    assert calls == ["a", "b"]
    assert any("the remaining 1 image(s) were not scanned: c" in line for line in said)
    assert "  c: not scanned" in said
    assert aggregate == 3


def test_another_exit_code_does_not_stop_the_batch(tmp_path):
    (_aggregate, codes), calls, _said = _batch(
        ["a", "b", "c"], tmp_path, {"b": SystemExit(2)}
    )

    assert calls == ["a", "b", "c"]
    assert codes["b"] == 2


def test_an_error_that_is_not_an_exit_is_never_swallowed(tmp_path):
    with pytest.raises(RuntimeError):
        _batch(["a", "b"], tmp_path, {"b": RuntimeError("boom")})


def test_a_huge_reference_gets_a_bounded_report_directory(tmp_path):
    directory = image_batch.report_directory(Path(tmp_path), "x" * (1 << 20), 1)

    assert len(directory.name) <= 2 + 1 + 60 + 1 + 8
