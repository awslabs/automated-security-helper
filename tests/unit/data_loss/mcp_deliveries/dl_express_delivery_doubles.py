"""Builders for source deliveries: zip archives held in memory, and a stand-in
for the git runner. Nothing here starts git or opens a network connection.

    from tests.unit.data_loss.mcp_deliveries.dl_express_delivery_doubles import zip_bytes
"""

import base64
import hashlib
import io
import zipfile
from pathlib import Path
from typing import Mapping
from unittest.mock import MagicMock

from automated_security_helper.cli.mcp import source_delivery as sd


def zip_bytes(members: list) -> bytes:
    """An archive with one member per (name, data) pair, in order. A repeated
    name makes zipfile warn; the caller wraps it in pytest.warns."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members:
            archive.writestr(name, data)
    return buffer.getvalue()


def with_name_bytes_replaced(data: bytes, old: bytes, new: bytes) -> bytes:
    """*data* with the name *old* replaced by *new* of the same length, in the
    local header and in the central directory."""
    if len(old) != len(new):
        raise ValueError("the replacement must keep the length")
    if data.count(old) != 2:
        raise ValueError("the name must appear exactly twice in the archive")
    return data.replace(old, new)


def deliver_zip(data: bytes, *, session_id: str, workspace_root: Path) -> Path:
    """The chunk-then-finalize sequence of one zip delivery."""
    upload_id = "up-" + hashlib.sha256(data).hexdigest()[:12]
    sd.set_source_zip_chunk(
        upload_id=upload_id,
        sequence=0,
        data_b64=base64.b64encode(data).decode("ascii"),
        last=True,
        workspace_root=workspace_root,
        session_id=session_id,
    )
    return sd.set_source_zip_finalize(
        upload_id=upload_id,
        expected_sha256=hashlib.sha256(data).hexdigest(),
        workspace_root=workspace_root,
        session_id=session_id,
    )


def read_tree(root: Path) -> dict:
    """{relative posix path: bytes} of every file under *root*."""
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class GitCalls:
    def __init__(self) -> None:
        self.argvs: list = []


def fake_git(files_by_path: Mapping[str, bytes], *, clone_stderr: str = ""):
    """A stand-in for the module's git runner: a clone writes *files_by_path*
    under the target and answers exit 0 with *clone_stderr*; a rev-parse
    answers exit 0; every argv is recorded on ``.calls.argvs``."""
    calls = GitCalls()

    def run(cmd, **kwargs):
        calls.argvs.append(list(cmd))
        result = MagicMock()
        result.returncode = 0
        result.stdout = ""
        result.stderr = ""
        if "clone" in cmd:
            target = Path(cmd[-1])
            for relative, data in files_by_path.items():
                path = target / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            result.stderr = clone_stderr
        return result

    run.calls = calls
    return run


def git_collision_stderr(paths: list) -> str:
    """git's English report of paths a folding volume merged."""
    head = (
        "warning: the following paths have collided (e.g. case-sensitive paths\n"
        "on a case-insensitive filesystem) and only one from the same\n"
        "colliding group is in the working tree:\n\n"
    )
    return head + "".join(f"  '{path}'\n" for path in paths)
