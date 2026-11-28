"""An OCI image layout builder: benign bytes only, written under a given root."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar"
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
PLATFORMS = ("amd64", "arm64", "s390x")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def put_blob(root: Path, data: bytes) -> str:
    """Write a blob under blobs/sha256 and return its hex."""
    hex_digest = sha(data)
    target = root / "blobs" / "sha256" / hex_digest
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return hex_digest


def descriptor(media_type: str, data: bytes) -> Dict[str, Any]:
    return {"mediaType": media_type, "digest": f"sha256:{sha(data)}", "size": len(data)}


def tar_bytes(member: str, text: str) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        data = text.encode("utf-8")
        info = tarfile.TarInfo(member)
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


LAYER_TEXTS = (
    ("layer-1.txt", "one\n"),
    ("layer-2.txt", "two\n"),
    ("layer-3.txt", "three\n"),
)


def layer_tars(position: int = 0) -> List[bytes]:
    """The layer tars of the image at *position* in a layout.

    Each member's text ends with the position, so no two images of one layout
    share a layer: a conversion that took one image's config and another image's
    layers shows in the bytes.
    """
    marked = [(name, f"{text}image {position}\n") for name, text in LAYER_TEXTS]
    return [tar_bytes(name, text) for name, text in marked]


def build_image(
    root: Path,
    architecture: str = "amd64",
    gzip_layers: bool = False,
    position: int = 0,
) -> Tuple[Dict[str, Any], Dict[str, Any], List[bytes]]:
    """Write one image's blobs. Returns (manifest document, its descriptor, plain tars)."""
    plain = layer_tars(position)
    stored = [gzip.compress(t) if gzip_layers else t for t in plain]
    for blob in stored:
        put_blob(root, blob)
    config = json.dumps(
        {
            "architecture": architecture,
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": [f"sha256:{sha(t)}" for t in plain],
            },
        }
    ).encode("utf-8")
    put_blob(root, config)
    manifest = {
        "schemaVersion": 2,
        "mediaType": MANIFEST_TYPE,
        "config": descriptor(CONFIG_TYPE, config),
        "layers": [descriptor(LAYER_TYPE, blob) for blob in stored],
    }
    manifest_bytes = json.dumps(manifest).encode("utf-8")
    put_blob(root, manifest_bytes)
    return manifest, descriptor(MANIFEST_TYPE, manifest_bytes), plain


def index_descriptor(root: Path, manifests: List[Any]) -> Dict[str, Any]:
    """Store an image index listing *manifests* as a blob. Returns its descriptor."""
    data = json.dumps({"schemaVersion": 2, "manifests": manifests}).encode("utf-8")
    put_blob(root, data)
    return descriptor(INDEX_TYPE, data)


def write_index(root: Path, manifests: List[Any]) -> None:
    (root / "oci-layout").write_text(
        '{"imageLayoutVersion": "1.0.0"}', encoding="utf-8"
    )
    (root / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": manifests}), encoding="utf-8"
    )


def build_layout(root: Path, *, manifests: int = 1, gzip_layers: bool = False):
    """A layout of *manifests* images. Returns (documents, descriptors, plain tars of the first)."""
    root.mkdir(parents=True, exist_ok=True)
    documents, descriptors, first_plain = [], [], None
    for position in range(manifests):
        document, desc, plain = build_image(
            root,
            PLATFORMS[position % len(PLATFORMS)]
            + ("" if position < 3 else str(position)),
            gzip_layers,
            position,
        )
        # Distinct manifests need distinct bytes, so each image carries its own
        # config, and its own layers: their text holds the image's position.
        documents.append(document)
        descriptors.append(desc)
        first_plain = first_plain or plain
    write_index(root, descriptors)
    return documents, descriptors, first_plain


def rewrite_manifest(root: Path, document: Dict[str, Any]) -> Dict[str, Any]:
    """Store *document* as the layout's only manifest. Returns its descriptor."""
    data = json.dumps(document).encode("utf-8")
    put_blob(root, data)
    desc = descriptor(MANIFEST_TYPE, data)
    write_index(root, [desc])
    return desc


def rewrite_manifest_bytes(root: Path, data: bytes) -> Dict[str, Any]:
    put_blob(root, data)
    desc = descriptor(MANIFEST_TYPE, data)
    write_index(root, [desc])
    return desc


def members(archive_path: Path) -> Dict[str, bytes]:
    with tarfile.open(archive_path) as archive:
        out = {}
        for member in archive.getmembers():
            handle = archive.extractfile(member)
            out[member.name] = handle.read() if handle else b""
        return out
