# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The planted inputs of the host-facts reader, written out once.

``utils/host_facts.py`` reads the machine it runs on through a ``Sources`` record of
callables. The tests of the reader, the tests of its processor facts and the snapshot
pin of the reference host all plant those callables, and what they plant is written
here so that the three share one copy: a ``Sources`` in which every read raises
``UnplantedRead``, a site of installed polars distributions, the first bytes of an ELF
executable, a ``/proc/cpuinfo`` text and the Linux host built from them.

Nothing here reads the machine it runs on. A source a test did not plant raises
``UnplantedRead``, which is not an ``Exception``, so a reader that reached for the real
host fails its test instead of answering from it. The module imports nothing from the
test modules, so any test, the snapshot tests included, can use it without importing
another test file.
"""

from __future__ import annotations

import dataclasses
import errno
import itertools
import struct
from importlib.metadata import PathDistribution
from pathlib import Path
from typing import Callable, Mapping, Optional

from automated_security_helper.utils.host_facts import Sources

# --------------------------------------------------------------------------------------
# Planting
# --------------------------------------------------------------------------------------


class UnplantedRead(BaseException):
    """A source the test did not plant was read: a read of the real host.

    Not an ``Exception``, so the readers' own ``except Exception`` cannot turn it into
    ``unknown`` and hide it.
    """


def unplanted(name: str) -> Callable[..., object]:
    """A source that raises ``UnplantedRead`` naming ``name`` when it is read."""

    def read(*args: object, **kwargs: object) -> object:
        raise UnplantedRead(name)

    return read


#: Every source raises ``UnplantedRead``. A test names what a reader may read.
NOTHING = Sources(
    **{field.name: unplanted(field.name) for field in dataclasses.fields(Sources)}
)


def planted(**sources: object) -> Sources:
    return dataclasses.replace(NOTHING, **sources)


def canonical(name: str) -> str:
    return name.lower().replace("_", "-")


# --------------------------------------------------------------------------------------
# The first bytes of an executable
# --------------------------------------------------------------------------------------


def planted_elf(
    interpreter: Optional[str], *, bits: int = 64, order: str = "little"
) -> bytes:
    """The first bytes of an ELF executable whose program loader is ``interpreter``.

    The bytes are an ELF header, two program headers (a loadable segment, then the
    interpreter segment) and the loader's name, in the width and byte order asked for.
    ``interpreter`` None gives the second header a note segment instead, which is what
    a statically linked executable has: no loader to name.
    """
    endian = "<" if order == "little" else ">"

    def pack(layout: str, *values: int) -> bytes:
        return struct.pack(endian + layout, *values)

    ident = bytes([0x7F, 0x45, 0x4C, 0x46, 2 if bits == 64 else 1])
    ident += bytes([1 if order == "little" else 2, 1]) + bytes(9)
    entry = 56 if bits == 64 else 32
    table = 64 if bits == 64 else 52
    end = table + 2 * entry
    name = b"" if interpreter is None else interpreter.encode("ascii") + b"\x00"
    length = len(name)
    top = end + length
    kind = 4 if interpreter is None else 3
    if bits == 64:
        header = pack("HHIQQQIHHHHHH", 2, 62, 1, 0, table, 0, 0, 64, entry, 2, 0, 0, 0)
        load = pack("IIQQQQQQ", 1, 5, 0, 0, 0, top, top, 4096)
        second = pack("IIQQQQQQ", kind, 4, end, end, end, length, length, 1)
    else:
        header = pack("HHIIIIIHHHHHH", 2, 3, 1, 0, table, 0, 0, 52, entry, 2, 0, 0, 0)
        load = pack("IIIIIIII", 1, 0, 0, 0, top, top, 5, 4096)
        second = pack("IIIIIIII", kind, end, end, end, length, length, 4, 1)
    return ident + header + load + second + name


# --------------------------------------------------------------------------------------
# polars installed in a site
# --------------------------------------------------------------------------------------

#: The text a default runtime (32 or 64) carries, as the 1.44 wheels write it.
DEFAULT_FLAGS_TEXT = (
    'BUILD_FEATURE_FLAGS = "+sse3,+ssse3,+sse4.1,+sse4.2,+popcnt,+cmpxchg16b,'
    '+avx,+avx2,+fma,+bmi1,+bmi2,+lzcnt,+pclmulqdq,+movbe"\n'
)
#: The text the compatibility runtime carries.
COMPAT_FLAGS_TEXT = (
    'BUILD_FEATURE_FLAGS = "+sse3,+ssse3,+sse4.1,+sse4.2,+popcnt,+cmpxchg16b"\n'
)
RUNTIME_INIT_TEXT = (
    "try:\n"
    "    from .build_feature_flags import BUILD_FEATURE_FLAGS\n"
    "except ImportError:\n"
    '    BUILD_FEATURE_FLAGS = ""\n'
)


_SITES = itertools.count()


class Site:
    """A directory of planted distributions that a planted ``distribution`` source reads.

    Each site is a new directory under ``root``, so one test can build several hosts.
    """

    def __init__(self, root: Path) -> None:
        self.root = root / f"site-{next(_SITES)}"
        self.root.mkdir(parents=True)
        self.distributions: dict[str, PathDistribution] = {}
        self.lookups: list[str] = []

    def add(
        self,
        name: str,
        version: str,
        *,
        headers: str = "",
        files: Optional[Mapping[str, str]] = None,
        installer: Optional[str] = None,
        direct_url: Optional[str] = None,
    ) -> PathDistribution:
        info = self.root / f"{name.replace('-', '_')}-{version}.dist-info"
        info.mkdir(parents=True)
        (info / "METADATA").write_text(
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n{headers}",
            encoding="utf-8",
        )
        record = []
        for relative, text in (files or {}).items():
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            record.append(f"{relative},,")
        if record:
            (info / "RECORD").write_text("\n".join(record) + "\n", encoding="utf-8")
        if installer is not None:
            (info / "INSTALLER").write_text(installer + "\n", encoding="utf-8")
        if direct_url is not None:
            (info / "direct_url.json").write_text(direct_url, encoding="utf-8")
        distribution = PathDistribution(info)
        self.distributions[canonical(name)] = distribution
        return distribution

    def add_runtime(
        self,
        selector: str,
        flags_text: Optional[str],
        *,
        version: str = "1.44.2",
        listed: bool = True,
    ) -> PathDistribution:
        """A polars runtime; ``flags_text`` None leaves the flags file out, and
        ``listed`` False leaves it out of the RECORD while it stays on disk."""
        package = f"_polars_runtime_{selector}"
        files = {f"{package}/__init__.py": RUNTIME_INIT_TEXT}
        if flags_text is not None and listed:
            files[f"{package}/build_feature_flags.py"] = flags_text
        distribution = self.add(f"polars-runtime-{selector}", version, files=files)
        if flags_text is not None and not listed:
            (self.root / package / "build_feature_flags.py").write_text(
                flags_text, encoding="utf-8"
            )
        return distribution

    def add_ash(
        self,
        *,
        requires_python: Optional[str] = "<3.15,>=3.11",
        installer: Optional[str] = "uv",
        direct_url: Optional[str] = None,
    ) -> PathDistribution:
        headers = (
            "" if requires_python is None else f"Requires-Python: {requires_python}\n"
        )
        return self.add(
            "automated-security-helper",
            "3.8.0",
            headers=headers,
            installer=installer,
            direct_url=direct_url,
        )

    def lookup(self, name: str) -> Optional[PathDistribution]:
        self.lookups.append(canonical(name))
        return self.distributions.get(canonical(name))


def polars_site(
    root: Path,
    *,
    runtimes: Optional[Mapping[str, Optional[str]]] = None,
    polars: Optional[str] = "1.44.2",
    ash: bool = True,
) -> Site:
    """polars with the locked runtime (32) by default, and ASH's own distribution."""
    site = Site(root)
    if polars is not None:
        site.add("polars", polars)
    for selector, text in (
        {"32": DEFAULT_FLAGS_TEXT} if runtimes is None else runtimes
    ).items():
        site.add_runtime(selector, text, version=polars or "1.44.2")
    if ash:
        site.add_ash()
    return site


# --------------------------------------------------------------------------------------
# A Linux host
# --------------------------------------------------------------------------------------


def cpuinfo(flags: str, *, later_flags: Optional[str] = None) -> str:
    """A /proc/cpuinfo text of a two-processor machine in the kernel's layout."""

    def block(index: int, line: str) -> str:
        return (
            f"processor\t: {index}\n"
            "vendor_id\t: PlantedVendor\n"
            "cpu family\t: 6\n"
            "model name\t: Planted CPU @ 2.50GHz\n"
            "cpu MHz\t\t: 2500.000\n"
            f"flags\t\t: {line}\n"
            "bugs\t\t: cpu_meltdown spectre_v1\n"
            "address sizes\t: 46 bits physical, 48 bits virtual\n"
            "power management:\n"
        )

    second = flags if later_flags is None else later_flags
    return block(0, flags) + "\n" + block(1, second)


#: An AVX2-class Intel part with the kernel's spellings (pni, sse4_1, abm, cx16).
SKYLAKE_FLAGS = (
    "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush "
    "dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm "
    "constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid "
    "aperfmperf pni pclmulqdq dtes64 monitor ds_cpl vmx est tm2 ssse3 sdbg fma cx16 "
    "xtpr pdcm pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave "
    "avx f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb pti ssbd ibrs ibpb "
    "stibp tpr_shadow vnmi flexpriority ept vpid ept_ad fsgsbase tsc_adjust bmi1 hle "
    "avx2 smep bmi2 erms invpcid rtm mpx rdseed adx smap clflushopt intel_pt xsaveopt "
    "xsavec xgetbv1 xsaves dtherm ida arat pln pts hwp hwp_notify hwp_act_window "
    "hwp_epp md_clear flush_l1d"
)

LINUX_PREFIX = "/home/u/.local/share/uv/tools/automated-security-helper"


def linux_host(
    root: Path,
    *,
    site: Optional[Site] = None,
    cpuinfo_text: Optional[str] = None,
    osrelease: str = "6.8.0-45-generic\n",
    env: Optional[Mapping[str, str]] = None,
    prefix: str = LINUX_PREFIX,
) -> Sources:
    """A supported Linux host: Ubuntu 24.04 on an AVX2-class x86-64 part, glibc, uv tool."""
    site = site if site is not None else polars_site(root)
    files = {
        "/proc/cpuinfo": cpuinfo(SKYLAKE_FLAGS)
        if cpuinfo_text is None
        else cpuinfo_text,
        "/proc/sys/kernel/osrelease": osrelease,
    }
    environment = dict(env or {})

    def read_text(path: str, limit: int) -> str:
        if path not in files:
            raise FileNotFoundError(errno.ENOENT, path)
        return files[path][:limit]

    def read_head(path: str, limit: int) -> bytes:
        return planted_elf("/lib64/ld-linux-x86-64.so.2")[:limit]

    return planted(
        sys_platform=lambda: "linux",
        machine=lambda: "x86_64",
        pointer_bits=lambda: 64,
        read_text=read_text,
        freedesktop_os_release=lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"},
        libc_version=lambda: "glibc 2.39",
        # The interpreter's executable names the glibc loader, so a C library read that
        # fails is still answered (the fallback is read from this file, never run).
        executable=lambda: "/usr/bin/python3",
        read_head=read_head,
        distribution=site.lookup,
        getenv=environment.get,
        sys_prefix=lambda: prefix,
        realpath=lambda path: path,
        home=lambda: "/home/u",
        python_version=lambda: (3, 12, 15, "final", 0),
        implementation_name=lambda: "cpython",
        gil_disabled=lambda: False,
        polars_plr_injected=lambda: False,
    )
