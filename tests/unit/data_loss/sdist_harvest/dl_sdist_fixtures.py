"""Builders for the sdist harvest suites: lock files, sdists and a driven converter.

Benign values only; deterministic; no network and no process. Import by dotted
path:

    from tests.unit.data_loss.sdist_harvest.dl_sdist_fixtures import lock_entry
"""

import gzip
import hashlib
import io
import json
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.converters import (
    SdistLockHarvester,
)
from automated_security_helper.plugin_modules.ash_builtin.converters import (
    sdist_lock_harvester as harvester_module,
)
from automated_security_helper.utils import download_utils
from automated_security_helper.utils.sdist_harvest import (
    HARVEST_DIR_NAME,
    HARVEST_MANIFEST_NAME,
)

ABSENT = object()
"""A value that makes ``uv_lock_text`` leave the key out."""


def sha256_of(data: "bytes | str") -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def sdist_url(name: str, version: str) -> str:
    return f"https://files.test.invalid/{name}-{version}.tar.gz"


def platform_wheel_url(name: str, version: str) -> str:
    return (
        f"https://files.test.invalid/{name}-{version}-cp312-cp312-"
        "manylinux_2_17_x86_64.whl"
    )


def pure_wheel_url(name: str, version: str) -> str:
    return f"https://files.test.invalid/{name}-{version}-py3-none-any.whl"


def lock_entry(
    name: Any,
    version: Any,
    *,
    sdist: Any = None,
    wheels: Any = None,
) -> Dict[str, Any]:
    """One ``[[package]]`` table in uv's key order."""
    entry: Dict[str, Any] = {
        "name": name,
        "version": version,
        "source": {"registry": "https://pypi.org/simple"},
        "sdist": (
            {
                "url": sdist_url(str(name), str(version)),
                "hash": "sha256:" + sha256_of(str(name)),
                "size": 1234,
            }
            if sdist is None
            else sdist
        ),
        "wheels": (
            [{"url": platform_wheel_url(str(name), str(version))}]
            if wheels is None
            else wheels
        ),
    }
    return entry


def sdist_for(
    name: str, version: str, payload: bytes, url: Optional[str] = None
) -> Dict[str, Any]:
    return {
        "url": sdist_url(name, version) if url is None else url,
        "hash": "sha256:" + sha256_of(payload),
        "size": len(payload),
    }


def _toml_string(value: str) -> str:
    """A TOML basic string holding *value*, in ASCII.

    The quote and the backslash are escaped, and so is every control character
    and every character outside ASCII. A character above U+FFFF is written as an
    8-digit escape; a lone surrogate keeps the 4-digit escape, which TOML
    refuses, so a row that plants one tests the refusal of the whole lockfile.
    """
    backslash = chr(92)
    pieces = ['"']
    for character in value:
        code = ord(character)
        if character in ('"', backslash):
            pieces.append(backslash + character)
        elif code < 0x20 or 0x7F <= code <= 0xFFFF:
            pieces.append(f"{backslash}u{code:04x}")
        elif code > 0xFFFF:
            pieces.append(f"{backslash}U{code:08x}")
        else:
            pieces.append(character)
    pieces.append('"')
    return "".join(pieces)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        inside = ", ".join(
            f"{key} = {_toml_value(item)}"
            for key, item in value.items()
            if item is not ABSENT
        )
        return "{ " + inside + " }"
    raise TypeError(f"no TOML spelling for {type(value).__name__}")


def uv_lock_text(entries: List[Any]) -> str:
    """A uv.lock holding *entries*; a non-dict entry turns the whole list into
    one TOML mixed array so that a string entry can be written."""
    lines = ["version = 1", ""]
    if any(not isinstance(entry, dict) for entry in entries):
        lines.append("package = [")
        for entry in entries:
            lines.append(f"    {_toml_value(entry)},")
        lines.append("]")
        return "\n".join(lines) + "\n"
    for entry in entries:
        lines.append("[[package]]")
        for key, value in entry.items():
            if value is ABSENT:
                continue
            lines.append(f"{key} = {_toml_value(value)}")
        lines.append("")
    return "\n".join(lines)


def with_line_after(text: str, anchor: str, line: str) -> str:
    lines = text.split("\n")
    for position, current in enumerate(lines):
        if current == anchor:
            lines.insert(position + 1, line)
            return "\n".join(lines)
    raise ValueError("the anchor line is not in the text")


# --------------------------------------------------------------------------
# Archive members


@dataclass(frozen=True)
class Member:
    name: str
    kind: str
    data: bytes = b""
    target: str = ""
    size: int = 0


def regular(name: str, data: bytes) -> Member:
    return Member(name, "regular", data=data)


def zeros(name: str, size: int) -> Member:
    return Member(name, "zeros", size=size)


def symlink(name: str, target: str) -> Member:
    return Member(name, "symlink", target=target)


def hardlink(name: str, target: str) -> Member:
    return Member(name, "hardlink", target=target)


def directory(name: str) -> Member:
    return Member(name, "directory")


class _ZeroReader:
    """A file object that yields *size* zero bytes without holding them."""

    def __init__(self, size: int):
        self._left = size

    def read(self, count: int = -1) -> bytes:
        if count < 0 or count > self._left:
            count = self._left
        self._left -= count
        return bytes(count)


def _info(member: Member) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=member.name)
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.mode = 0o644
    if member.kind == "regular":
        info.size = len(member.data)
    elif member.kind == "zeros":
        info.size = member.size
    elif member.kind == "symlink":
        info.type = tarfile.SYMTYPE
        info.linkname = member.target
    elif member.kind == "hardlink":
        info.type = tarfile.LNKTYPE
        info.linkname = member.target
    elif member.kind == "directory":
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
    else:
        raise ValueError(member.kind)
    return info


def _write_members(handle: Any, members: Iterable[Member]) -> None:
    with gzip.GzipFile(
        filename="", fileobj=handle, mode="wb", compresslevel=1, mtime=0
    ) as zipped:
        with tarfile.open(
            fileobj=zipped,
            mode="w",
            format=tarfile.GNU_FORMAT,
            encoding="utf-8",
            errors="surrogateescape",
        ) as archive:
            for member in members:
                info = _info(member)
                if member.kind == "regular":
                    archive.addfile(info, io.BytesIO(member.data))
                elif member.kind == "zeros":
                    archive.addfile(info, _ZeroReader(member.size))  # type: ignore[arg-type]
                else:
                    archive.addfile(info)


def write_sdist(path: Path, members: Iterable[Member]) -> Path:
    with path.open("wb") as handle:
        _write_members(handle, members)
    return path


def sdist_bytes(members: Iterable[Member]) -> bytes:
    buffer = io.BytesIO()
    _write_members(buffer, members)
    return buffer.getvalue()


def cargo_sdist(name: str, version: str, label: str) -> bytes:
    return sdist_bytes(
        [
            regular(
                f"{name}-{version}/Cargo.lock",
                f"# lockfile {label}\nversion = 3\n".encode(),
            )
        ]
    )


def cargo_lock_of(label: str) -> bytes:
    return f"# lockfile {label}\nversion = 3\n".encode()


class ServedSdists:
    """Stands in for ``download_utils._open_url``: serves pinned payloads and
    counts the URLs asked for."""

    def __init__(self, payloads: Dict[str, bytes]):
        self.payloads = payloads
        self.calls: List[str] = []

    def __call__(self, url: str, timeout: float) -> io.BytesIO:
        self.calls.append(url)
        if url not in self.payloads:
            raise AssertionError(f"unexpected fetch of {url}")
        return io.BytesIO(self.payloads[url])


ANY_COMPONENT = "*"
"""A name in a ``fail_one_write`` tail that matches any one path component."""


def fail_one_write(
    monkeypatch: pytest.MonkeyPatch, tail: Sequence[str], error: BaseException
) -> List[Path]:
    """Make the harvester's first write of one file raise *error*.

    The two helpers the harvester writes with, one for a lockfile's bytes and one
    for a manifest's text, are wrapped: the first call whose target path ends in
    the names of *tail* raises *error* before anything is written, and every
    other call is the real one. A name in *tail* that is ``*`` matches any one path
    component, so a write is named by its file and the package directory above it
    whatever the version directory is called; such a tail never matches a write
    into the cache entry, whose path holds no package directory. The list it
    returns holds the target of the call that failed, so a row can check that
    the failure was injected.
    """
    wanted = tuple(tail)
    failed: List[Path] = []

    def ends_with_tail(target: Path) -> bool:
        parts = target.parts[-len(wanted) :]
        return len(parts) == len(wanted) and all(
            name in (ANY_COMPONENT, part) for name, part in zip(wanted, parts)
        )

    def failing(real: Callable[..., Any]) -> Callable[..., Any]:
        def write(path: Path, *args: Any, **kwargs: Any) -> Any:
            target = Path(path)
            if not failed and ends_with_tail(target):
                failed.append(target)
                raise error
            return real(path, *args, **kwargs)

        return write

    for helper in ("write_bytes_atomically", "write_text_atomically"):
        monkeypatch.setattr(
            harvester_module, helper, failing(getattr(harvester_module, helper))
        )
    return failed


def harvester(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    lockfiles: Dict[str, str],
    *,
    served: Optional[ServedSdists] = None,
    offline: bool = False,
    config: Any = None,
) -> SdistLockHarvester:
    """A converter over lock files written under ``tmp_path/src``, with the
    scan set fixed to the given order and the one opener replaced."""
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    paths: List[str] = []
    for relative, text in lockfiles.items():
        target = source / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="")
        paths.append(str(target))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg-cache"))
    if offline:
        monkeypatch.setenv("ASH_OFFLINE", "YES")
    else:
        monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.setattr(
        download_utils, "_open_url", served if served is not None else ServedSdists({})
    )
    monkeypatch.setattr(harvester_module, "scan_set", lambda **_kwargs: list(paths))
    context = PluginContext(
        source_dir=source,
        output_dir=tmp_path / "out",
        config=config or get_default_config(),
    )
    return SdistLockHarvester(context=context)


def harvest_dir(converter: SdistLockHarvester, name: str, version: str) -> Path:
    return converter.results_dir.joinpath(HARVEST_DIR_NAME, name, version)


def manifest_of(converter: SdistLockHarvester, name: str, version: str) -> dict:
    return json.loads(
        harvest_dir(converter, name, version)
        .joinpath(HARVEST_MANIFEST_NAME)
        .read_text(encoding="utf-8")
    )


def expected_manifest_for_pin(
    name: str,
    version: str,
    url: str,
    pin: str,
    lockfiles: Sequence[str] = ("Cargo.lock",),
) -> dict:
    """The manifest of a harvest of the sdist pinned by *pin* (a sha256)."""
    return {
        "package": name,
        "version": version,
        "parent_purl": f"pkg:pypi/{name}@{version}",
        "sdist_url": url,
        "sdist_sha256": pin,
        "lockfiles": list(lockfiles),
    }


def expected_manifest(
    name: str,
    version: str,
    url: str,
    payload: bytes,
    lockfiles: Sequence[str] = ("Cargo.lock",),
) -> dict:
    return expected_manifest_for_pin(name, version, url, sha256_of(payload), lockfiles)


EVERY_LOCKFILE = ("Cargo.lock", "go.sum", "package-lock.json")
"""The lockfile names the harvest looks for when every ecosystem is on."""

NO_FIELD = object()
"""A value that makes ``warm_cache_entry`` leave a field out of the index."""


def warm_cache_entry(
    tmp_path: Path,
    pin: str,
    files: Dict[str, bytes],
    *,
    index_format: Any = harvester_module._CACHE_FORMAT,
    looked_for: Any = EVERY_LOCKFILE,
) -> Path:
    """Write the cache entry a harvest of the sdist pinned by *pin* leaves behind.

    The entry is where the harvester reads it (under the ``XDG_CACHE_HOME`` the
    ``harvester`` fixture sets): *files*, a name-to-bytes mapping, beside an index
    that lists them with the real digest of each. ``index_format`` and
    ``looked_for`` are the index fields a current entry carries, by default;
    ``NO_FIELD`` leaves either one out, as an entry written before they existed
    has none, and any other value is written as given. A pin whose entry is warm
    needs no fetch, so the sdist behind it is never served. Returns the entry's
    directory.
    """
    entry = tmp_path / "xdg-cache" / "ash" / "sdist-harvest" / pin
    entry.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (entry / name).write_bytes(data)
    index: Dict[str, Any] = {
        "sha256": pin,
        "lockfiles": sorted(files),
        "digests": {name: sha256_of(data) for name, data in files.items()},
    }
    if index_format is not NO_FIELD:
        index["format"] = index_format
    if looked_for is not NO_FIELD:
        index["looked_for"] = looked_for
    (entry / "cached-lockfiles.json").write_text(
        json.dumps(index) + "\n", encoding="utf-8"
    )
    return entry
