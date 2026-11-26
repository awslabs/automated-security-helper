"""Doubles for the download tests: installed tools with receipts, and a fake
HTTP response. Nothing here opens a network connection.

    from tests.unit.data_loss.download_inputs.dl_express_download_doubles import installed_tool
"""

import hashlib
import os
from pathlib import Path

from automated_security_helper.utils import download_utils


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
