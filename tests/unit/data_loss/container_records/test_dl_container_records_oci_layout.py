"""Out-of-spec OCI image layouts re-packed as a docker archive.

A layout is one image: a bad element refuses the conversion whole and names
which part, and an index of several images says which were not converted.
"""

from __future__ import annotations

import copy
import gzip
import json

import pytest

from automated_security_helper.utils import oci_layout_archive
from automated_security_helper.utils.oci_layout_archive import (
    LayoutConversionError,
    layout_to_docker_archive,
)
from tests.unit.data_loss.container_records import dl_oci_layout as oci
from tests.unit.data_loss.container_records.dl_ascii_failure import ascii_text
from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def layout(tmp_path):
    root = tmp_path / "layout"
    documents, descriptors, plain = oci.build_layout(root)
    return root, documents[0], plain


@pytest.fixture
def destination(tmp_path):
    (tmp_path / "out").mkdir()
    return tmp_path / "out" / "image.tar"


def _assert_converted(destination, plain):
    """The archive holds the first image: its config and its own layers.

    ``plain`` is the first image's layer tars. The layers of every image of a
    layout differ, so another image's layers under this config would not match.
    """
    found = oci.members(destination)
    listing = json.loads(found["manifest.json"])[0]
    assert json.loads(found[listing["Config"]])["architecture"] == "amd64"
    assert len(listing["Layers"]) == 3
    for name, expected in zip(listing["Layers"], plain):
        assert found[name] == expected


def _refused(root, destination, *needles):
    with pytest.raises(LayoutConversionError) as excinfo:
        layout_to_docker_archive(root, destination)
    message = str(excinfo.value)
    left_beside = list(destination.parent.iterdir())
    assert left_beside == []
    for needle in needles:
        # Written in ASCII: a refusal that repeats a lone surrogate would carry it
        # into the report.
        assert needle in message, ascii_text(message)


def test_a_valid_layout_converts_every_layer_in_order(layout, destination, capture):
    root, _manifest, plain = layout

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    ("mutate", "needles"),
    [
        (
            lambda m: with_value_at(m, "/layers/1", "a-layer"),
            ("layer 2 of the image manifest",),
        ),
        (
            lambda m: without_member(m, "/layers/1/digest"),
            ("layer 2 of the image manifest", "names no digest"),
        ),
        (
            lambda m: with_value_at(m, "/layers/1/digest", ""),
            ("layer 2 of the image manifest",),
        ),
        (
            lambda m: with_value_at(m, "/layers/1/digest", "sha256:../../x"),
            ("layer 2 of the image manifest", "digest"),
        ),
        (
            lambda m: with_value_at(m, "/layers/1/digest", "sha256:" + "a" * 64),
            ("layer 2 of the image manifest", "not in the layout"),
        ),
        (lambda m: without_member(m, "/config"), ("names no config",)),
        (lambda m: with_value_at(m, "/layers", []), ("lists no layers",)),
    ],
    ids=[
        "layer-string",
        "layer-no-digest",
        "layer-empty-digest",
        "layer-path-digest",
        "layer-gone-blob",
        "no-config",
        "no-layers",
    ],
)
def test_a_bad_layer_entry_refuses_the_layout_and_names_the_layer(
    layout, destination, mutate, needles
):
    root, manifest, _plain = layout
    oci.rewrite_manifest(root, mutate(manifest))

    _refused(root, destination, *needles)


def test_a_lone_surrogate_digest_is_refused(layout, destination):
    root, manifest, _plain = layout
    oci.rewrite_manifest_bytes(
        root, json_text_with_lone_surrogate_at(manifest, "/layers/1/digest").encode()
    )

    _refused(root, destination, "digest")


def test_a_repeated_layers_key_is_refused_not_half_converted(layout, destination):
    root, manifest, _plain = layout
    text = json_text_with_repeated_member(manifest, "/layers", [manifest["layers"][2]])
    oci.rewrite_manifest_bytes(root, text.encode())

    _refused(root, destination, "is not readable JSON", "layers", "more than once")


def test_a_repeated_manifests_key_in_the_index_is_refused(layout, destination):
    root, manifest, _plain = layout
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    text = json_text_with_repeated_member(index, "/manifests", [])
    (root / "index.json").write_text(text, encoding="utf-8")

    _refused(root, destination, "index.json", "manifests", "more than once")


def test_a_manifests_member_that_is_not_a_list_is_refused(layout, destination):
    root, _manifest, _plain = layout
    (root / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": 5}), encoding="utf-8"
    )

    _refused(root, destination, "index.json", "manifests", "not a list")


@pytest.mark.parametrize("kind", ["bad-gzip", "truncated-gzip"])
def test_a_gzip_layer_that_cannot_be_read_is_refused_by_name(
    kind, tmp_path, destination
):
    root = tmp_path / "gz-layout"
    documents, _descriptors, _plain = oci.build_layout(root, gzip_layers=True)
    manifest = copy.deepcopy(documents[0])
    if kind == "bad-gzip":
        blob = b"\x1f\x8b" + b"benign bytes that are not gzip"
    else:
        whole = gzip.compress(oci.layer_tars()[1])
        blob = whole[: len(whole) // 2]
    oci.put_blob(root, blob)
    manifest["layers"][1] = oci.descriptor(oci.LAYER_TYPE, blob)
    oci.rewrite_manifest(root, manifest)

    _refused(root, destination, "layer", "gzip")


# PIN rows: the base already refuses or converts correctly.


def test_a_zstd_layer_is_refused_by_name(layout, destination):
    root, manifest, _plain = layout
    blob = b"\x28\xb5\x2f\xfd" + b"benign bytes"
    oci.put_blob(root, blob)
    manifest["layers"][1] = oci.descriptor(oci.LAYER_TYPE, blob)
    oci.rewrite_manifest(root, manifest)

    _refused(root, destination, "zstd")


def _nest_the_index(root, wraps):
    """index.json listing one index that lists one index ..., *wraps* indexes
    deep, over the image the layout already holds."""
    inner = json.loads((root / "index.json").read_text(encoding="utf-8"))["manifests"]
    for _ in range(wraps):
        inner = [oci.index_descriptor(root, inner)]
    oci.write_index(root, inner)


def test_an_index_nested_to_the_depth_limit_is_converted(layout, destination, capture):
    root, _manifest, plain = layout
    _nest_the_index(root, oci_layout_archive._MAX_INDEX_DEPTH)

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "past", [1, 2], ids=["one-past-the-limit", "two-past-the-limit"]
)
def test_an_index_nested_past_the_depth_limit_is_refused(layout, destination, past):
    root, _manifest, _plain = layout
    _nest_the_index(root, oci_layout_archive._MAX_INDEX_DEPTH + past)

    _refused(root, destination, "nests too deeply")


def test_a_manifest_nested_too_deep_is_refused_by_name(layout, destination):
    root, _manifest, _plain = layout
    oci.rewrite_manifest_bytes(root, ("[" * 100000).encode())

    _refused(root, destination, "is not readable JSON")


def test_a_manifest_that_is_not_readable_json_is_refused(layout, destination):
    root, manifest, _plain = layout
    oci.rewrite_manifest_bytes(root, UNDECODABLE_UTF8 + json_text(manifest).encode())

    _refused(root, destination, "is not readable JSON")


def test_a_truncated_manifest_is_refused(layout, destination):
    root, manifest, _plain = layout
    oci.rewrite_manifest_bytes(
        root, cut_inside(json_text(manifest), '"layers"').encode()
    )

    _refused(root, destination, "is not readable JSON")


def test_a_one_mebibyte_layer_is_converted(layout, destination):
    root, manifest, plain = layout
    big = oci.tar_bytes("big.txt", "x" * (1 << 20))
    oci.put_blob(root, big)
    manifest["layers"][1] = oci.descriptor(oci.LAYER_TYPE, big)
    oci.rewrite_manifest(root, manifest)

    layout_to_docker_archive(root, destination)
    found = oci.members(destination)

    assert found[f"{oci.sha(big)}/layer.tar"] == big


def test_an_unknown_field_is_ignored(layout, destination, capture):
    root, manifest, plain = layout
    oci.rewrite_manifest(root, with_member(manifest, "", "annotations", {"note": "x"}))

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_no_ash_warning(capture)


# An index of several images: the first is converted, and the rest are named.


def test_an_index_of_three_converts_the_first_and_names_the_others(
    tmp_path, destination, capture
):
    root = tmp_path / "multi"
    _documents, _descriptors, plain = oci.build_layout(root, manifests=3)

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_ash_warning_naming(
        capture, "index.json", "manifests[1]", "manifests[2]", "not converted"
    )


def test_an_index_entry_that_is_not_an_object_is_named(tmp_path, destination, capture):
    root = tmp_path / "multi"
    _documents, descriptors, plain = oci.build_layout(root, manifests=3)
    oci.write_index(root, [descriptors[0], "an-entry", descriptors[2]])

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_ash_warning_naming(capture, "index.json", "manifests[1]")
    assert_ash_warning_naming(capture, "manifests[2]", "not converted")


# An image found through a nested index: every level names its own entries.


def test_the_entries_beside_a_nested_index_are_named(tmp_path, destination, capture):
    root = tmp_path / "nested"
    _documents, descriptors, plain = oci.build_layout(root, manifests=3)
    nested = oci.index_descriptor(root, [descriptors[0]])
    oci.write_index(root, [nested, descriptors[1], "an-entry"])

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_ash_warning_naming(
        capture,
        "index.json",
        "manifests[0]",
        "manifests[1]",
        "manifests[2]",
        "not converted",
    )


def test_an_entry_that_is_not_an_object_before_a_nested_index_is_named(
    tmp_path, destination, capture
):
    root = tmp_path / "nested"
    _documents, descriptors, plain = oci.build_layout(root, manifests=1)
    nested = oci.index_descriptor(root, [descriptors[0]])
    oci.write_index(root, ["an-entry", nested])

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_ash_warning_naming(
        capture, "index.json", "manifests[0] is not a descriptor object", "manifests[1]"
    )


def test_a_nested_levels_own_entries_are_named_too(tmp_path, destination, capture):
    root = tmp_path / "nested"
    _documents, descriptors, plain = oci.build_layout(root, manifests=3)
    nested = oci.index_descriptor(root, [descriptors[0], descriptors[1]])
    oci.write_index(root, [nested])

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_ash_warning_naming(
        capture, "the index sha256:", "manifests[1]", "not converted"
    )


# An attestation manifest listed beside the image, as buildx writes one.


def _attested(descriptor, of):
    """*descriptor* as buildx lists an attestation manifest of the image *of*."""
    return {
        **descriptor,
        "annotations": {
            "vnd.docker.reference.type": "attestation-manifest",
            "vnd.docker.reference.digest": of["digest"],
        },
        "platform": {"architecture": "unknown", "os": "unknown"},
    }


def test_an_attestation_manifest_is_named_as_one_not_as_an_image_left_out(
    tmp_path, destination, capture
):
    root = tmp_path / "attested"
    _documents, descriptors, plain = oci.build_layout(root, manifests=2)
    oci.write_index(root, [descriptors[0], _attested(descriptors[1], descriptors[0])])

    layout_to_docker_archive(root, destination)
    record = assert_ash_warning_naming(
        capture, "index.json", "manifests[1] is an attestation manifest"
    )
    message = record.getMessage()

    _assert_converted(destination, plain)
    assert "not converted" not in message


def test_an_attestation_and_a_second_image_are_each_named_for_what_they_are(
    tmp_path, destination, capture
):
    root = tmp_path / "attested"
    _documents, descriptors, plain = oci.build_layout(root, manifests=3)
    oci.write_index(
        root,
        [descriptors[0], _attested(descriptors[1], descriptors[0]), descriptors[2]],
    )

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_ash_warning_naming(
        capture,
        "manifests[1] is an attestation manifest",
        "manifests[2] not converted",
    )


def test_two_attestation_manifests_are_named_together(tmp_path, destination, capture):
    root = tmp_path / "attested"
    _documents, descriptors, plain = oci.build_layout(root, manifests=3)
    oci.write_index(
        root,
        [
            descriptors[0],
            _attested(descriptors[1], descriptors[0]),
            _attested(descriptors[2], descriptors[0]),
        ],
    )

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_ash_warning_naming(
        capture, "manifests[1], manifests[2] are attestation manifests"
    )


@pytest.mark.parametrize(
    "annotations",
    [
        ["attestation-manifest"],
        "attestation-manifest",
        {"vnd.docker.reference.type": "sbom"},
        {"vnd.docker.reference.type": ["attestation-manifest"]},
    ],
    ids=["a-list", "a-string", "another-type", "a-list-for-the-type"],
)
def test_an_annotation_that_is_not_the_attestation_mark_leaves_the_entry_not_converted(
    annotations, tmp_path, destination, capture
):
    root = tmp_path / "annotated"
    _documents, descriptors, plain = oci.build_layout(root, manifests=2)
    marked = {**descriptors[1], "annotations": annotations}
    oci.write_index(root, [descriptors[0], marked])

    layout_to_docker_archive(root, destination)

    _assert_converted(destination, plain)
    assert_ash_warning_naming(capture, "index.json", "manifests[1] not converted")
