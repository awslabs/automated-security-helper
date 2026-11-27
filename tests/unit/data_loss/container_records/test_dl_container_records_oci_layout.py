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
    found = oci.members(destination)
    listing = json.loads(found["manifest.json"])[0]
    # Every image of a multi-image layout carries the same layers, so the config
    # tells which image was converted: the first one is amd64.
    assert json.loads(found[listing["Config"]])["architecture"] == "amd64"
    assert len(listing["Layers"]) == 3
    for name, expected in zip(listing["Layers"], plain):
        assert found[name] == expected


def _refused(root, destination, *needles):
    with pytest.raises(LayoutConversionError) as excinfo:
        layout_to_docker_archive(root, destination)
    message = str(excinfo.value)
    assert not destination.exists()
    for needle in needles:
        assert needle in message, message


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


def test_an_index_nested_past_the_depth_limit_is_refused(layout, destination):
    root, _manifest, _plain = layout
    inner = json.loads((root / "index.json").read_text(encoding="utf-8"))["manifests"]
    for _ in range(oci_layout_archive._MAX_INDEX_DEPTH + 2):
        data = json.dumps({"schemaVersion": 2, "manifests": inner}).encode()
        oci.put_blob(root, data)
        inner = [
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": f"sha256:{oci.sha(data)}",
                "size": len(data),
            }
        ]
    oci.write_index(root, inner)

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
