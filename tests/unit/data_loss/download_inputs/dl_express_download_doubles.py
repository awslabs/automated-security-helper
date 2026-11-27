"""Doubles for the download tests: installed tools with receipts, and a fake
HTTP response. Nothing here opens a network connection.

    from tests.unit.data_loss.download_inputs.dl_express_download_doubles import installed_tool
"""

import hashlib
import os
from pathlib import Path

from automated_security_helper.utils import download_utils


class FakeResponse:
    """An HTTP response served from memory: the body in pieces, a declared
    length (None for none), and the URL it says it landed at."""

    def __init__(self, body: bytes, *, declared, landing: str) -> None:
        self._body = body
        self.length = declared
        self.headers = {}
        self._landing = landing

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._body)
        piece, self._body = self._body[:size], self._body[size:]
        return piece

    def geturl(self) -> str:
        return self._landing

    def __enter__(self):
        return self

    def __exit__(self, *exc_info) -> None:
        return None


def fake_open(*responses):
    """A stand-in for the module's URL opener that answers with *responses*
    in order and records every URL asked for on ``.urls``."""
    queue = list(responses)

    def opener(url, timeout):
        opener.urls.append(url)
        return queue.pop(0)

    opener.urls = []
    return opener


def installed_tool(
    destination: Path, name: str, data: bytes, url: str, archive_sha: str
) -> dict:
    """Write *name* under *destination* and its install receipt; return the
    receipt as written."""
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / name
    target.write_bytes(data)
    os.chmod(target, 0o755)
    receipt = {
        "url": url,
        "sha256": archive_sha,
        "installed_sha256": hashlib.sha256(data).hexdigest(),
    }
    written = download_utils.write_receipt(destination, name, receipt)
    if written is None:
        raise RuntimeError("the receipt could not be written for the test")
    return receipt
