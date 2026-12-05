# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Only ``utils/host_facts.py`` reads the processor, translation and WSL facts it owns.

``usable_home`` is the one place ASH decides whether there is a home directory, and a
test holds every other module to it. The host-facts module is held the same way for the
reads that decide the processor, translation and WSL facts, so that a second reader
cannot drift from the first (two tokens for one fact, one with the Windows build gate and
one without) and so that a notice cannot be raised on a reading the support register
never saw:

* ``sysctlbyname("sysctl.proc_translated")``, which says whether macOS runs the process
  translated, and the three ``machdep.cpu`` feature strings its processor level is read
  from;
* ``/proc/cpuinfo``, the flags of the processor, and ``/proc/sys/kernel/osrelease``, the
  kernel release that says whether the host is WSL;
* ``IsProcessorFeaturePresent``, the Windows feature constants;
* ``IsWow64Process2``, the Windows machine types that say whether x64 runs on arm64.

The list is the reader's own: a test derives from the reader's syntax tree every name it
asks the host for, and holds that set to the list below, so a read added to the reader
that the list lacks turns it red. The derivation fails closed. It refuses a source that
no table places, a name that no constant gives and no table says the caller supplies, a
source reached without ``_src``, a library export reached by ``getattr`` or on another
library handle, and a call of ``open`` that no table lists, so a read it cannot follow
is a failure and not a silence.

The guard reads each module's syntax tree, as the other one-reader guards of this suite
do, not its text. A string constant that holds a token is a read (``open("/proc/cpuinfo")``,
``b"sysctl.proc_translated"``, a command line that names the file), and so is an attribute
or a name of that spelling (``kernel32.IsWow64Process2``), an import of it, and a
``getattr`` of it by a constant. A name built from pieces is a read too, by the last piece
(``Path("/proc") / "cpuinfo"``): a constant that is only that piece, with or without
dots or slashes at its ends, is flagged (``"machdep.cpu."`` in ``"machdep.cpu." +
"features"``). A docstring or a comment that only names a token is not a read: a text
grep failed on the module docs that say where a fact comes from. The other sysctl read
in the package (``kern.bootsessionuuid`` in the container-leftovers sweep) is a
different fact and stays where it is.

Some spellings are no token of the reader, which has no need of them, and are still
other ways to ask the host what the reader asks once: the kernel release through
``uname`` or ``/proc/version``, the WSL variables, and a library that reads the
processor file. They sit in a table of their own, held to every module but the reader,
so the walk of the reader and the exactness tests leave them alone.
"""

from __future__ import annotations

import ast
import dataclasses
import inspect
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from automated_security_helper.utils import host_facts
from automated_security_helper.utils.host_facts import Sources

pytestmark = pytest.mark.unit

# Spelled from this file's own location, as the other package walks in this directory
# are, so the scratch-tree walk guard can resolve the root: a path read from an
# imported module (``inspect.getfile``) is one it cannot resolve.
PACKAGE_ROOT = Path(__file__).resolve().parents[3] / "automated_security_helper"
READER = Path(inspect.getfile(host_facts)).resolve()

#: Spelled as strings: a path or a sysctl name.
STRING_TOKENS = (
    "sysctl.proc_translated",
    "machdep.cpu.features",
    "machdep.cpu.leaf7_features",
    "machdep.cpu.extfeatures",
    "/proc/cpuinfo",
    "/proc/sys/kernel/osrelease",
)
#: Spelled as names: a function of the Windows API, read as an attribute, a name, an
#: import or a string given to ``getattr``.
NAME_TOKENS = ("IsProcessorFeaturePresent", "IsWow64Process2")
ALL_TOKENS = STRING_TOKENS + NAME_TOKENS
#: A string token built from pieces ends in a piece that is a whole constant of its own
#: (``"cpuinfo"`` in ``Path("/proc") / "cpuinfo"``). Each piece here appears in no other
#: module of the package, so a constant equal to it is a read of the token it belongs to.
#: Dots and slashes at the ends of a constant are not compared, so ``"machdep.cpu."`` (the
#: prefix of ``"machdep.cpu." + "features"``) and ``".extfeatures"`` are pieces, and
#: ``"/proc"`` and ``"sysctl."`` are not. A piece that is an ordinary word
#: (``features``) is left out.
PIECES = (
    "cpuinfo",
    "osrelease",
    "proc_translated",
    "leaf7_features",
    "extfeatures",
    "machdep",
    "machdep.cpu",
)

#: Spellings that are no token of the reader and that no other module may spell. The
#: reader has no need of them, so the walk of the reader and the exactness tests do not
#: look for them. Each is another way to ask the host what the reader asks it once. A
#: string is flagged where a constant holds it.
SECOND_SOURCE_STRINGS = {
    "/proc/version": "the kernel's version banner, which names Microsoft on WSL",
    "WSL_DISTRO_NAME": "a variable every WSL session sets",
    "WSL_INTEROP": "a variable a WSL session with interop sets",
}
#: A name is flagged as an attribute, a name or an import of that spelling, and as a
#: string that is the name or a command line that starts with it.
SECOND_SOURCE_NAMES = {
    "uname": "uname(2) through os or platform: its release is the kernel release",
}
#: A library is flagged where it is imported.
SECOND_SOURCE_LIBRARIES = {
    "cpuinfo": "py-cpuinfo, whose job is reading the processor file and CPUID",
}


def _docstring_constants(tree: ast.AST) -> set[int]:
    """The ids of the string nodes that are a module, class or function docstring."""
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            first = node.body[0] if node.body else None
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                found.add(id(first.value))
    return found


def reads_of_the_owned_facts(source: str) -> list[tuple[str, int]]:
    """``(token or piece, line)`` for each place ``source`` reads an owned fact."""
    tree = ast.parse(source)
    docstrings = _docstring_constants(tree)
    hits: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) not in docstrings:
            value = node.value
            if isinstance(value, bytes):
                value = value.decode("latin-1")
            if isinstance(value, str):
                hits.extend(
                    (token, node.lineno) for token in ALL_TOKENS if token in value
                )
                bare = value.strip("./")
                hits.extend((piece, node.lineno) for piece in PIECES if bare == piece)
        elif isinstance(node, ast.Attribute) and node.attr in NAME_TOKENS:
            hits.append((node.attr, node.lineno))
        elif isinstance(node, ast.Name) and node.id in NAME_TOKENS:
            hits.append((node.id, node.lineno))
        elif isinstance(node, ast.alias) and node.name.split(".")[-1] in NAME_TOKENS:
            hits.append((node.name.split(".")[-1], getattr(node, "lineno", 0)))
    return sorted(set(hits))


@pytest.mark.parametrize(
    ("source", "token"),
    [
        pytest.param('open("/proc/cpuinfo")', "/proc/cpuinfo", id="open-the-file"),
        pytest.param(
            'Path("/proc/cpuinfo").read_text()', "/proc/cpuinfo", id="path-read-text"
        ),
        pytest.param(
            'run(["cat", "/proc/cpuinfo"])', "/proc/cpuinfo", id="a-command-naming-it"
        ),
        pytest.param(
            'subprocess.run("grep avx /proc/cpuinfo", shell=True)',
            "/proc/cpuinfo",
            id="a-command-line-naming-it",
        ),
        pytest.param(
            'libc.sysctlbyname(b"sysctl.proc_translated", None, None, None, 0)',
            "sysctl.proc_translated",
            id="the-translation-sysctl-as-bytes",
        ),
        pytest.param(
            'NAME = "sysctl.proc_translated"',
            "sysctl.proc_translated",
            id="the-translation-sysctl-as-a-constant",
        ),
        pytest.param(
            "kernel32.IsProcessorFeaturePresent(10)",
            "IsProcessorFeaturePresent",
            id="the-feature-call",
        ),
        pytest.param(
            "check = IsProcessorFeaturePresent",
            "IsProcessorFeaturePresent",
            id="the-feature-name",
        ),
        pytest.param(
            'getattr(kernel32, "IsWow64Process2", None)',
            "IsWow64Process2",
            id="getattr-by-constant",
        ),
        pytest.param(
            "fn = kernel32.IsWow64Process2", "IsWow64Process2", id="the-machine-call"
        ),
        pytest.param(
            "from winapi import IsWow64Process2", "IsWow64Process2", id="an-import"
        ),
        pytest.param('f"/proc/cpuinfo?{x}"', "/proc/cpuinfo", id="inside-an-f-string"),
        # The macOS feature strings and the kernel release are reads of the reader too.
        pytest.param(
            'libc.sysctlbyname(b"machdep.cpu.features", None, size, None, 0)',
            "machdep.cpu.features",
            id="the-feature-string-sysctl",
        ),
        pytest.param(
            'KEY = "machdep.cpu.leaf7_features"',
            "machdep.cpu.leaf7_features",
            id="the-leaf7-sysctl",
        ),
        pytest.param(
            'KEY = "machdep.cpu.extfeatures"',
            "machdep.cpu.extfeatures",
            id="the-extended-feature-sysctl",
        ),
        pytest.param(
            'open("/proc/sys/kernel/osrelease")',
            "/proc/sys/kernel/osrelease",
            id="the-kernel-release-file",
        ),
        # A name built from pieces is still a read: its last piece stands alone.
        pytest.param('Path("/proc") / "cpuinfo"', "cpuinfo", id="a-joined-path"),
        pytest.param(
            'os.path.join("/proc", "cpuinfo")', "cpuinfo", id="a-path-joined-by-os-path"
        ),
        pytest.param(
            'PROC = Path("/proc")\nFLAGS = PROC / "cpuinfo"\n',
            "cpuinfo",
            id="a-path-joined-to-a-module-constant",
        ),
        pytest.param(
            'Path("/proc/sys/kernel") / "osrelease"',
            "osrelease",
            id="the-kernel-release-joined",
        ),
        pytest.param(
            'name = "sysctl." + "proc_translated"',
            "proc_translated",
            id="the-translation-sysctl-added-up",
        ),
        pytest.param(
            '".".join(("machdep", "cpu", "features"))',
            "machdep",
            id="a-feature-sysctl-joined-by-dots",
        ),
        pytest.param(
            'prefix = "machdep.cpu"\nname = prefix + ".extfeatures"',
            "machdep.cpu",
            id="a-feature-sysctl-after-its-prefix",
        ),
        # A piece with a dot at one end is still that piece: the prefix of a name that
        # another constant finishes, or the finish of one that a prefix began.
        pytest.param(
            'name = "machdep.cpu." + "features"',
            "machdep.cpu",
            id="a-feature-sysctl-added-up-from-its-dotted-prefix",
        ),
        pytest.param(
            'name = f"machdep.cpu.{kind}"',
            "machdep.cpu",
            id="a-feature-sysctl-in-an-f-string",
        ),
        pytest.param(
            'name = prefix + ".extfeatures"',
            "extfeatures",
            id="a-feature-sysctl-by-its-dotted-suffix",
        ),
        pytest.param(
            'name = "sysctl" + ".proc_translated"',
            "proc_translated",
            id="the-translation-sysctl-by-its-dotted-suffix",
        ),
    ],
)
def test_the_guard_flags_a_read_of_an_owned_fact(source, token):
    """Must-flag controls, read by the same walk as the package."""
    assert token in {found for found, _line in reads_of_the_owned_facts(source)}, source


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            'def f():\n    """Reads /proc/cpuinfo and IsWow64Process2."""\n    return 1\n',
            id="a-function-docstring",
        ),
        pytest.param(
            '"""The flags come from /proc/cpuinfo."""\nVALUE = 1\n',
            id="a-module-docstring",
        ),
        pytest.param(
            'class C:\n    """sysctl.proc_translated."""\n', id="a-class-docstring"
        ),
        pytest.param(
            "# /proc/cpuinfo, sysctl.proc_translated\nx = 1\n", id="a-comment"
        ),
        pytest.param(
            'libc.sysctlbyname(b"kern.bootsessionuuid", None, size, None, 0)',
            id="another-sysctl-name",
        ),
        pytest.param('open("/proc/meminfo")', id="another-proc-file"),
        pytest.param('open("/proc/self/cwd")', id="a-third-proc-file"),
        pytest.param("kernel32.IsWow64Process(h, byref(x))", id="the-older-wow64-call"),
        pytest.param("kernel32.GetCurrentProcess()", id="another-kernel32-call"),
        pytest.param("platform.machine()", id="the-stdlib-machine-name"),
        # A sysctl name the reader does not read is not one it owns: the reader's own
        # reads and the owned names are held to one set by the derivation test below.
        pytest.param(
            'libc.sysctlbyname(b"machdep.cpu.brand_string", None, size, None, 0)',
            id="another-machdep-sysctl",
        ),
        # A piece counts only when it is a whole constant: prose that names it, a name
        # spelled like it and the import of a module that holds it are not reads.
        pytest.param(
            'message = "could not read the cpuinfo of this host"',
            id="a-message-that-names-a-piece",
        ),
        pytest.param("cpuinfo = 1\nprint(cpuinfo)", id="a-name-spelled-like-a-piece"),
        pytest.param(
            "import planted_cpuinfo_double",
            id="an-import-of-a-made-up-module-that-holds-a-piece",
        ),
        pytest.param('Path("/proc") / "meminfo"', id="another-joined-proc-file"),
        # The ends of a constant are not compared with the pieces: the prefix of a
        # path and the prefix of a sysctl name are no piece.
        pytest.param('root = "/proc"', id="a-proc-prefix-alone"),
        pytest.param('prefix = "sysctl."', id="a-sysctl-prefix-alone"),
        # A docstring that would be flagged as code, were it not a docstring.
        pytest.param(
            'def f():\n    """cpuinfo"""\n', id="a-docstring-that-is-only-a-piece"
        ),
    ],
)
def test_the_guard_passes_what_is_not_a_read(source):
    """Must-not-flag controls."""
    assert reads_of_the_owned_facts(source) == [], source


def test_a_token_in_a_docstring_is_not_a_read_but_the_same_text_in_code_is():
    docstring = 'def f():\n    """/proc/cpuinfo"""\n'
    statement = 'def f():\n    """text"""\n    return "/proc/cpuinfo"\n'
    assert reads_of_the_owned_facts(docstring) == []
    assert reads_of_the_owned_facts(statement) == [("/proc/cpuinfo", 3)]


def test_a_piece_in_a_docstring_is_not_a_read_but_the_same_text_in_code_is():
    docstring = 'def f():\n    """cpuinfo"""\n'
    statement = 'def f():\n    """x"""\n    return "cpuinfo"\n'
    assert reads_of_the_owned_facts(docstring) == []
    assert reads_of_the_owned_facts(statement) == [("cpuinfo", 3)]


def second_sources_of_the_owned_facts(source: str) -> list[tuple[str, int]]:
    """``(spelling, line)`` for each place ``source`` spells a second source.

    Read as ``reads_of_the_owned_facts`` reads: a string constant that holds a
    spelling, an attribute, a name or an import of it. A docstring or a comment that
    only names one is not a read.
    """
    tree = ast.parse(source)
    docstrings = _docstring_constants(tree)
    hits: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) not in docstrings:
            value = node.value
            if isinstance(value, bytes):
                value = value.decode("latin-1")
            if isinstance(value, str):
                hits.extend(
                    (spelling, node.lineno)
                    for spelling in SECOND_SOURCE_STRINGS
                    if spelling in value
                )
                hits.extend(
                    (name, node.lineno)
                    for name in SECOND_SOURCE_NAMES
                    if value.split(None, 1)[:1] == [name]
                )
        elif isinstance(node, ast.Attribute) and node.attr in SECOND_SOURCE_NAMES:
            hits.append((node.attr, node.lineno))
        elif isinstance(node, ast.Name) and node.id in SECOND_SOURCE_NAMES:
            hits.append((node.id, node.lineno))
        elif (
            isinstance(node, ast.alias)
            and node.name.split(".")[-1] in SECOND_SOURCE_NAMES
        ):
            hits.append((node.name.split(".")[-1], getattr(node, "lineno", 0)))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in SECOND_SOURCE_LIBRARIES:
                    hits.append((top, node.lineno))
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            top = (node.module or "").split(".")[0]
            if top in SECOND_SOURCE_LIBRARIES:
                hits.append((top, node.lineno))
    return sorted(set(hits))


@pytest.mark.parametrize(
    ("source", "spelling"),
    [
        pytest.param(
            "import os\nrelease = os.uname().release\n",
            "uname",
            id="the-kernel-release-through-os-uname",
        ),
        pytest.param(
            "import platform\nrelease = platform.uname().release\n",
            "uname",
            id="the-kernel-release-through-platform-uname",
        ),
        pytest.param("from os import uname\n", "uname", id="an-import-of-uname"),
        pytest.param('subprocess.run(["uname", "-r"])', "uname", id="a-uname-command"),
        pytest.param(
            'subprocess.run("uname -r", shell=True)',
            "uname",
            id="a-uname-command-line",
        ),
        pytest.param(
            'open("/proc/version")', "/proc/version", id="the-kernel-version-banner"
        ),
        pytest.param(
            'Path("/proc/version").read_text()',
            "/proc/version",
            id="the-banner-read-by-path",
        ),
        pytest.param(
            'os.environ.get("WSL_DISTRO_NAME")',
            "WSL_DISTRO_NAME",
            id="the-wsl-distribution-variable",
        ),
        pytest.param(
            '"WSL_INTEROP" in os.environ',
            "WSL_INTEROP",
            id="the-wsl-interop-variable",
        ),
        pytest.param("import cpuinfo\n", "cpuinfo", id="the-py-cpuinfo-import"),
        pytest.param(
            "from cpuinfo import get_cpu_info\n",
            "cpuinfo",
            id="a-from-import-of-py-cpuinfo",
        ),
        pytest.param(
            "import cpuinfo.cpuinfo as probe\n",
            "cpuinfo",
            id="a-submodule-import-of-py-cpuinfo",
        ),
    ],
)
def test_the_guard_flags_a_second_source_of_an_owned_fact(source, spelling):
    """Must-flag controls for the table of second sources."""
    found = {hit for hit, _line in second_sources_of_the_owned_facts(source)}
    assert spelling in found, source


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(
            'def f():\n    """/proc/version, WSL_INTEROP and uname."""\n    return 1\n',
            id="a-docstring-that-names-them",
        ),
        pytest.param(
            "# uname, /proc/version, WSL_DISTRO_NAME\nx = 1\n", id="a-comment"
        ),
        pytest.param(
            "import planted_cpuinfo_double\n", id="an-import-of-a-made-up-module"
        ),
        pytest.param(
            'username = "uname_of_the_user"', id="a-name-that-only-contains-it"
        ),
        pytest.param("platform.machine()", id="the-stdlib-machine-name"),
        pytest.param('os.environ.get("HOME")', id="another-variable"),
        pytest.param('open("/proc/meminfo")', id="another-proc-file"),
    ],
)
def test_the_guard_passes_what_is_not_a_second_source(source):
    """Must-not-flag controls for the table of second sources."""
    assert second_sources_of_the_owned_facts(source) == [], source


def offenders(
    root: Path,
    reader: Path,
    reads: Callable[[str], list[tuple[str, int]]] = reads_of_the_owned_facts,
) -> dict[str, list[tuple[str, int]]]:
    """Each module under ``root`` other than ``reader`` that ``reads`` finds hits in."""
    found = {}
    for path in sorted(root.rglob("*.py")):
        if path.resolve() == reader.resolve():
            continue
        # A file that does not parse fails here: a guard that skipped it would pass
        # over exactly the file it could not read.
        hits = reads(path.read_text(encoding="utf-8"))
        if hits:
            found[path.relative_to(root).as_posix()] = hits
    return found


def test_no_other_module_reads_the_owned_facts():
    assert offenders(PACKAGE_ROOT, READER) == {}


def test_no_other_module_spells_a_second_source_of_the_owned_facts():
    assert offenders(PACKAGE_ROOT, READER, second_sources_of_the_owned_facts) == {}


def test_the_reader_is_the_host_facts_module():
    assert READER.relative_to(PACKAGE_ROOT) == Path("utils/host_facts.py")


def test_the_walk_sees_the_reader_read_every_owned_fact():
    """The control for the walk: the one module that may read them does read them all."""
    source = READER.read_text(encoding="utf-8")
    assert {token for token, _line in reads_of_the_owned_facts(source)} == set(
        ALL_TOKENS
    )


#: What each field of ``Sources`` is called, taken from the record itself, so that a
#: source added to it has to be placed in one of the tables below before the tests pass.
SOURCE_FIELDS = frozenset(field.name for field in dataclasses.fields(Sources))
#: The sources that read a file or a sysctl by a name the reader gives them: the names
#: they are asked for are the ones the guard owns.
READ_SOURCES = ("read_text", "read_head", "sysctl_int", "sysctl_str")
#: The other sources, and why none reads a file or a sysctl by a name of its own.
NON_READ_SOURCES = {
    "sys_platform": "the interpreter's own platform string",
    "machine": "the machine name the operating system reports",
    "sysconfig_platform": "the platform the interpreter was built for",
    "pointer_bits": "the interpreter's own pointer size",
    "freedesktop_os_release": "the os-release record, read by the standard library",
    "mac_version": "the macOS version, read by the standard library",
    "windows_version": "the Windows version the interpreter holds",
    "wow64_machines": "one Windows export, named by the walk of libraries",
    "windows_feature_present": "one Windows export, named by the walk of libraries",
    "libc_version": "the version the C library reports for itself",
    "executable": "the path of the interpreter's own executable",
    "distribution": "an installed distribution, looked up by name",
    "getenv": "an environment variable the install and runtime questions read",
    "sys_prefix": "the interpreter's own prefix",
    "realpath": "a path with its links followed, for the install channel",
    "home": "the home directory, for the install channel",
    "python_version": "the interpreter's own version",
    "implementation_name": "the interpreter's own implementation name",
    "gil_disabled": "the interpreter's own build option",
    "polars_plr_injected": "whether something put its own polars core in place",
}
#: The non-read sources the reader reaches as ``self._sources.<name>`` and not through
#: ``self._src``: each is read again on every call, so none goes through the memory
#: ``_src`` keeps for what cannot change within a process.
DIRECT_SOURCES = ("getenv", "realpath", "home", "polars_plr_injected")
#: The reads whose name no constant gives in the reader, by the source and the text of
#: the name, and why the name comes from the caller.
CALLER_SUPPLIED = {
    ("read_head", "path"): (
        "the path of the interpreter's own executable, which the executable "
        "source gives and the loader read passes on"
    ),
}
#: The calls on a library handle that the reader makes and that ask for no fact of
#: their own, and why.
SUPPORT_CALLS = {
    "GetCurrentProcess": "the handle ``IsWow64Process2`` is asked about",
    "sysctlbyname": "the call every sysctl read makes",
}
#: The calls of ``open`` the reader makes, by the function that makes them, and why.
FILE_OPENS = {
    "_live_read_head": "the live file source, which opens the path it is given",
    "read_runtime_flags": "the flags file of a polars runtime, found by its file list",
}
#: The one place the reader looks up a source by a name held in a variable, by the text
#: of the lookup, and why.
DYNAMIC_LOOKUPS = {
    "getattr(self._sources, name)": "the lookup ``_src`` makes for every read",
}

#: What the derivation refuses, by name.
NO_SOURCE_NAME = "a source no constant names"
UNPLACED_SOURCE = "a source no table places"
NAME_NOT_GIVEN = "a read whose name is not its second argument"
NAME_NOT_RESOLVED = "a name no constant gives and no table says the caller supplies"
UNLISTED_DIRECT_SOURCE = "a source reached without _src that no table lists"
UNLISTED_LOOKUP = "a source looked up by a name no constant gives"
SOURCES_HANDED_ON = "the record of sources handed on"
SRC_HANDED_ON = "a read through _src handed on"
UNFOLLOWED_LIBRARY = "a library kept where the walk cannot follow it"
UNNAMED_EXPORT = "a library export named by no constant"
UNLISTED_OPEN = "a file opened where no table lists it"

_LIBRARY_LOADERS = frozenset({"WinDLL", "OleDLL", "CDLL", "PyDLL", "LoadLibrary"})
_LIBRARY_NAMESPACES = frozenset({"windll", "oledll", "cdll", "pydll"})


def _terminal_name(node: ast.AST) -> str:
    """The last name of a dotted expression, or an empty string."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _assignment(node: ast.AST) -> tuple[list[ast.expr], ast.expr | None]:
    """The targets and the value of an assignment statement, else no value."""
    if isinstance(node, ast.Assign):
        return list(node.targets), node.value
    if isinstance(node, ast.AnnAssign) and node.value is not None:
        return [node.target], node.value
    return [], None


def _in_functions(tree: ast.AST) -> Iterator[tuple[ast.AST, str]]:
    """Each node of ``tree`` with the name of the function that holds it.

    A node outside every function has the empty name.
    """
    pending: list[tuple[ast.AST, str]] = [(tree, "")]
    while pending:
        node, function = pending.pop()
        yield node, function
        for child in ast.iter_child_nodes(node):
            held = (
                child.name
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                else function
            )
            pending.append((child, held))


class ReaderWalk:
    """The reader's syntax tree, read for what it asks the host for.

    ``asked`` is every name the reader hands to a read source or looks up on a library
    handle, as an attribute or as ``getattr`` of a constant. A handle is ``kernel32``, a
    name bound to ``ctypes.WinDLL(...)`` or ``ctypes.CDLL(...)``, or
    ``ctypes.windll.<dll>``. A name is a string, a module constant, or the variable of a
    loop over those.

    ``refused`` is each read the walk cannot account for, as ``(what, line)``: a source
    that no table places, a name that no constant gives and no table says the caller
    supplies, a source reached without ``_src`` that no table lists, a library export
    named by a variable, a library the walk cannot follow, and a call of ``open`` that
    no table lists. A read it cannot follow is a failure, never a silence.

    ``used`` is the table entries the reader relies on, so that a test can hold each
    table to the reader and find an entry that went stale.
    """

    def __init__(self, source: str) -> None:
        self.tree = ast.parse(source)
        self.asked: set[str] = set()
        self.refused: list[tuple[str, int]] = []
        self.used: set[tuple[str, object]] = set()
        self._constants: dict[str, ast.expr] = {}
        self._loops: dict[str, list[ast.expr]] = {}
        self._libraries: set[str] = {"kernel32"}
        self._followed: set[int] = set()
        self._index()
        for node, function in _in_functions(self.tree):
            line = getattr(node, "lineno", 0)
            if isinstance(node, ast.Call):
                self._call(node, function, line)
            elif isinstance(node, ast.Attribute):
                self._attribute(node, line)

    def _index(self) -> None:
        """Note the module constants, the loops, the libraries and what is followed."""
        for node in self.tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    self._constants[target.id] = node.value
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.value is not None
            ):
                self._constants[node.target.id] = node.value
        for node in ast.walk(self.tree):
            if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
                self._loops.setdefault(node.target.id, []).append(node.iter)
            targets, value = _assignment(node)
            if value is not None and self._is_library(value):
                names = [
                    target.id for target in targets if isinstance(target, ast.Name)
                ]
                self._libraries.update(names)
                if len(names) == len(targets):
                    self._followed.add(id(value))
            if isinstance(node, ast.Attribute):
                self._followed.add(id(node.value))
            elif isinstance(node, ast.Call):
                self._followed.add(id(node.func))
                if _terminal_name(node.func) == "getattr" and node.args:
                    self._followed.add(id(node.args[0]))

    def _is_library(self, node: ast.expr) -> bool:
        """Whether ``node`` is a ctypes library.

        A name bound to one, a call that loads one, or ``windll.<dll>`` and its kin.
        """
        if isinstance(node, ast.Name):
            return node.id in self._libraries
        if isinstance(node, ast.Call):
            return _terminal_name(node.func) in _LIBRARY_LOADERS
        return (
            isinstance(node, ast.Attribute)
            and _terminal_name(node.value) in _LIBRARY_NAMESPACES
        )

    def _strings(self, node: ast.expr, seen: frozenset[str]) -> tuple[set[str], bool]:
        """The strings ``node`` can be, and whether the walk found every one of them."""
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return {node.value}, True
            return set(), False
        found: set[str] = set()
        whole = True
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            for element in node.elts:
                part, complete = self._strings(element, seen)
                found |= part
                whole = whole and complete
            return found, whole
        if isinstance(node, ast.Name) and node.id not in seen:
            values = list(self._loops.get(node.id, ()))
            if node.id in self._constants:
                values.append(self._constants[node.id])
            for value in values:
                part, complete = self._strings(value, seen | {node.id})
                found |= part
                whole = whole and complete
            return found, whole and bool(values)
        return set(), False

    def _call(self, node: ast.Call, function: str, line: int) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "_src":
            self._source_read(node, line)
        elif (
            isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2
        ):
            self._getattr(node, line)
        name = _terminal_name(func)
        if name in _LIBRARY_LOADERS and id(node) not in self._followed:
            self.refused.append((UNFOLLOWED_LIBRARY, line))
        if name == "open":
            if function in FILE_OPENS:
                self.used.add(("open", function))
            else:
                self.refused.append((UNLISTED_OPEN, line))

    def _source_read(self, node: ast.Call, line: int) -> None:
        first = node.args[0] if node.args else None
        if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
            self.refused.append((NO_SOURCE_NAME, line))
            return
        source = first.value
        if source in NON_READ_SOURCES:
            return
        if source not in READ_SOURCES:
            self.refused.append((UNPLACED_SOURCE, line))
            return
        if len(node.args) < 2 or isinstance(node.args[1], ast.Starred):
            self.refused.append((NAME_NOT_GIVEN, line))
            return
        name = node.args[1]
        found, whole = self._strings(name, frozenset())
        self.asked |= found
        if whole:
            return
        key = (source, ast.unparse(name))
        if key in CALLER_SUPPLIED:
            self.used.add(("caller", key))
        else:
            self.refused.append((NAME_NOT_RESOLVED, line))

    def _getattr(self, node: ast.Call, line: int) -> None:
        handle, name = node.args[0], node.args[1]
        given = (
            name.value
            if isinstance(name, ast.Constant) and isinstance(name.value, str)
            else None
        )
        if self._is_library(handle):
            if given is None:
                self.refused.append((UNNAMED_EXPORT, line))
            else:
                self.asked.add(given)
        elif isinstance(handle, ast.Attribute) and handle.attr == "_sources":
            if given is not None:
                self._direct(given, line)
            elif ast.unparse(node) in DYNAMIC_LOOKUPS:
                self.used.add(("lookup", ast.unparse(node)))
            else:
                self.refused.append((UNLISTED_LOOKUP, line))

    def _direct(self, name: str, line: int) -> None:
        if name in DIRECT_SOURCES:
            self.used.add(("direct", name))
        else:
            self.refused.append((UNLISTED_DIRECT_SOURCE, line))

    def _attribute(self, node: ast.Attribute, line: int) -> None:
        if isinstance(node.value, ast.Attribute) and node.value.attr == "_sources":
            self._direct(node.attr, line)
        if self._is_library(node.value):
            self.asked.add(node.attr)
        if isinstance(node.ctx, ast.Load) and id(node) not in self._followed:
            if node.attr == "_sources":
                self.refused.append((SOURCES_HANDED_ON, line))
            elif node.attr == "_src":
                self.refused.append((SRC_HANDED_ON, line))


def names_the_reader_asks_the_host_for(source: str) -> set[str]:
    """Every host name ``source`` hands to a read source or looks up on a library.

    The reader asks the host for a file or a sysctl through ``self._src("<source>",
    <name>, ...)`` and for a Windows or C library call through an attribute of a library
    handle, or ``getattr`` of one by a constant. A name given as a string, as a module
    constant or as the variable of a loop over a tuple of those is found. A name only
    its caller knows (the interpreter's own executable) is not, and the walk refuses it
    unless ``CALLER_SUPPLIED`` lists it.
    """
    return ReaderWalk(source).asked


def reads_no_table_accounts_for(source: str) -> list[tuple[str, int]]:
    """``(what, line)`` for each read ``source`` makes that no table accounts for."""
    return ReaderWalk(source).refused


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param(
            'self._src("read_text", "/proc/x", 64)', {"/proc/x"}, id="a-text-read"
        ),
        pytest.param(
            'self._src("read_head", "/proc/x", 64)', {"/proc/x"}, id="a-head-read"
        ),
        pytest.param('self._src("sysctl_int", "a.b")', {"a.b"}, id="an-integer-sysctl"),
        pytest.param(
            'self._src("sysctl_str", "machdep.cpu.brand_string")',
            {"machdep.cpu.brand_string"},
            id="a-string-sysctl-that-is-new",
        ),
        pytest.param(
            'NAME = "x.y"\nself._src("sysctl_int", NAME)', {"x.y"}, id="a-constant"
        ),
        pytest.param(
            'KEYS = ("a.b", "c.d")\nfor key in KEYS:\n    self._src("sysctl_str", key)\n',
            {"a.b", "c.d"},
            id="a-loop-over-a-tuple-of-strings",
        ),
        pytest.param(
            'A = "a.b"\nB = "c.d"\nKEYS = (A, B)\n'
            'for key in KEYS:\n    self._src("sysctl_str", key)\n',
            {"a.b", "c.d"},
            id="a-loop-over-a-tuple-of-constants",
        ),
        pytest.param("kernel32.IsNewCall(1)", {"IsNewCall"}, id="a-kernel32-call"),
        pytest.param(
            "kernel32.IsNewCall.restype = 1", {"IsNewCall"}, id="a-kernel32-setting"
        ),
        pytest.param(
            'self._src("read_head", path, 4096)', set(), id="a-name-only-its-caller-has"
        ),
        pytest.param(
            'self._src("getenv", "HOME")', set(), id="a-source-that-reads-no-file"
        ),
        pytest.param(
            "libc.sysctlbyname(key, None, 0)",
            set(),
            id="a-call-on-a-name-bound-to-no-library",
        ),
        # An export reached another way than ``kernel32.<name>`` on a bare name.
        pytest.param(
            'getattr(kernel32, "GetNativeSystemInfo", None)',
            {"GetNativeSystemInfo"},
            id="a-getattr-on-kernel32",
        ),
        pytest.param(
            "ctypes.windll.kernel32.GetNativeSystemInfo(byref(info))",
            {"GetNativeSystemInfo"},
            id="an-export-on-ctypes-windll",
        ),
        pytest.param(
            "windll.ntdll.RtlGetVersion(byref(info))",
            {"RtlGetVersion"},
            id="an-export-on-another-windll-library",
        ),
        pytest.param(
            'ntdll = ctypes.WinDLL("ntdll")\nntdll.RtlGetVersion(byref(info))\n',
            {"RtlGetVersion"},
            id="an-export-on-another-loaded-library",
        ),
        pytest.param(
            'getattr(ctypes.windll.kernel32, "GetVersionExW")',
            {"GetVersionExW"},
            id="a-getattr-on-a-windll-library",
        ),
        pytest.param(
            'ctypes.WinDLL("kernel32").GetTickCount()',
            {"GetTickCount"},
            id="an-export-on-a-library-where-it-is-loaded",
        ),
        pytest.param(
            'libc = ctypes.CDLL("libc.dylib")\nlibc.sysctlbyname(key, None, 0)\n',
            {"sysctlbyname"},
            id="a-call-on-a-loaded-c-library",
        ),
        pytest.param("ctypes.byref(value)", set(), id="a-ctypes-helper-is-no-library"),
        pytest.param('getattr(settings, "name")', set(), id="a-getattr-on-no-library"),
    ],
)
def test_the_derivation_finds_the_names_the_reader_asks_the_host_for(source, expected):
    """The control for the test below: the walk finds each way the reader names a read."""
    assert names_the_reader_asks_the_host_for(source) == expected


@pytest.mark.parametrize(
    ("source", "refusal"),
    [
        pytest.param(
            'self._src("read_bytes", "/proc/self/auxv")',
            UNPLACED_SOURCE,
            id="a-source-no-table-places",
        ),
        pytest.param(
            'self._src(which, "/proc/self/auxv")',
            NO_SOURCE_NAME,
            id="a-source-no-constant-names",
        ),
        pytest.param(
            'self._src("read_text", path="/proc/version")',
            NAME_NOT_GIVEN,
            id="a-name-given-as-a-keyword",
        ),
        pytest.param(
            'self._src("read_text", *names)',
            NAME_NOT_GIVEN,
            id="a-name-given-as-a-star-argument",
        ),
        pytest.param(
            'self._src("read_text", "/proc/" + leaf, 64)',
            NAME_NOT_RESOLVED,
            id="a-name-added-up",
        ),
        pytest.param(
            'self._src("read_text", f"/proc/{leaf}", 64)',
            NAME_NOT_RESOLVED,
            id="a-name-in-an-f-string",
        ),
        pytest.param(
            'def f(self):\n    path = "/proc/version"\n'
            '    return self._src("read_text", path, 64)\n',
            NAME_NOT_RESOLVED,
            id="a-function-local-name",
        ),
        pytest.param(
            'KEYS = ["a.b"]\nout = {k: self._src("sysctl_str", k) for k in KEYS}\n',
            NAME_NOT_RESOLVED,
            id="a-name-in-a-comprehension",
        ),
        pytest.param(
            'KEYS = ("a.b", name)\nfor key in KEYS:\n    self._src("sysctl_str", key)\n',
            NAME_NOT_RESOLVED,
            id="a-tuple-with-a-name-no-constant-gives",
        ),
        pytest.param(
            'self._src("read_head", other, 4096)',
            NAME_NOT_RESOLVED,
            id="a-caller-supplied-name-no-table-lists",
        ),
        pytest.param(
            'self._sources.read_text("/proc/version", 64)',
            UNLISTED_DIRECT_SOURCE,
            id="a-read-source-reached-without-src",
        ),
        pytest.param(
            'getattr(self._sources, "read_text")("/proc/version", 64)',
            UNLISTED_DIRECT_SOURCE,
            id="a-read-source-fetched-by-getattr",
        ),
        pytest.param(
            'getattr(self._sources, which)("/proc/version", 64)',
            UNLISTED_LOOKUP,
            id="a-source-looked-up-by-another-variable",
        ),
        pytest.param(
            'sources = self._sources\nsources.read_text("/proc/version", 64)\n',
            SOURCES_HANDED_ON,
            id="the-record-of-sources-handed-on",
        ),
        pytest.param(
            'read = self._src\nread("read_text", "/proc/version", 64)\n',
            SRC_HANDED_ON,
            id="a-read-through-src-handed-on",
        ),
        pytest.param(
            'self._library = ctypes.WinDLL("kernel32")',
            UNFOLLOWED_LIBRARY,
            id="a-library-kept-on-an-attribute",
        ),
        pytest.param(
            'keep(ctypes.WinDLL("kernel32"))',
            UNFOLLOWED_LIBRARY,
            id="a-library-passed-on",
        ),
        pytest.param(
            "getattr(kernel32, name)",
            UNNAMED_EXPORT,
            id="an-export-named-by-a-variable",
        ),
        pytest.param(
            'def probe():\n    return open("/proc/version")\n',
            UNLISTED_OPEN,
            id="a-file-opened-in-a-function-no-table-lists",
        ),
        pytest.param(
            'import io\nio.open("/proc/version")\n',
            UNLISTED_OPEN,
            id="a-file-opened-at-module-scope",
        ),
    ],
)
def test_the_walk_refuses_a_read_no_table_accounts_for(source, refusal):
    """Must-flag controls: each plants a read the walk has to refuse."""
    refused = {what for what, _line in reads_no_table_accounts_for(source)}
    assert refusal in refused, source


@pytest.mark.parametrize(
    "source",
    [
        pytest.param('self._src("getenv", "HOME")', id="a-source-that-reads-no-file"),
        pytest.param(
            'self._src("read_head", path, 4096)', id="a-name-its-caller-supplies"
        ),
        pytest.param(
            'self._src("sysctl_str", "machdep.cpu.brand_string")',
            id="a-sysctl-name-given-as-a-string",
        ),
        pytest.param(
            'KEYS = ("a.b", "c.d")\nfor key in KEYS:\n    self._src("sysctl_str", key)\n',
            id="a-loop-over-a-tuple-of-strings",
        ),
        pytest.param(
            'self._sources.getenv("HOME")', id="a-listed-source-reached-directly"
        ),
        pytest.param(
            "function = getattr(self._sources, name)",
            id="the-listed-lookup-by-a-variable",
        ),
        pytest.param("self._sources = Sources()", id="the-record-of-sources-stored"),
        pytest.param(
            'kernel32 = ctypes.WinDLL("kernel32")\n'
            "kernel32.IsWow64Process2.restype = 1\n",
            id="a-library-bound-to-a-name",
        ),
        pytest.param(
            'ctypes.WinDLL("kernel32").GetTickCount()',
            id="a-library-used-where-it-is-loaded",
        ),
        pytest.param(
            "def _live_read_head(path, limit):\n"
            '    with open(path, "rb") as handle:\n'
            "        return handle.read(limit)\n",
            id="a-file-opened-where-a-table-lists-it",
        ),
        pytest.param(
            "value = ctypes.c_int(0)\nvalue.value\n", id="a-ctypes-value-is-no-library"
        ),
        pytest.param('x = getattr(settings, "name")', id="a-getattr-on-no-library"),
    ],
)
def test_the_walk_accepts_a_read_a_table_accounts_for(source):
    """Must-not-flag controls."""
    assert reads_no_table_accounts_for(source) == [], source


@pytest.mark.parametrize(
    ("source", "entry"),
    [
        pytest.param(
            'self._src("read_head", path, 4096)',
            ("caller", ("read_head", "path")),
            id="a-caller-supplied-name",
        ),
        pytest.param(
            'self._sources.getenv("HOME")',
            ("direct", "getenv"),
            id="a-source-reached-directly",
        ),
        pytest.param(
            'def _live_read_head(path, limit):\n    return open(path, "rb")\n',
            ("open", "_live_read_head"),
            id="a-listed-open",
        ),
        pytest.param(
            "function = getattr(self._sources, name)",
            ("lookup", "getattr(self._sources, name)"),
            id="the-listed-lookup",
        ),
    ],
)
def test_the_walk_records_the_table_entry_a_read_uses(source, entry):
    """The control for the stale-entry check: the walk says which entry a read used."""
    assert entry in ReaderWalk(source).used


def test_the_guards_names_are_exactly_what_the_reader_asks_the_host_for():
    """A read added to the reader that the guard does not own turns this red."""
    asked = names_the_reader_asks_the_host_for(READER.read_text(encoding="utf-8"))
    assert asked - set(SUPPORT_CALLS) == set(ALL_TOKENS)
    # Each support call is asked, so the table of them holds nothing that went stale.
    assert set(SUPPORT_CALLS) <= asked


def test_every_read_the_reader_makes_is_one_a_table_accounts_for():
    """A read the walk cannot follow, or that no table lists, turns this red."""
    walk = ReaderWalk(READER.read_text(encoding="utf-8"))
    assert walk.refused == []
    # Each table entry is used, so no table holds an entry that went stale.
    assert walk.used == {
        *(("caller", key) for key in CALLER_SUPPLIED),
        *(("direct", name) for name in DIRECT_SOURCES),
        *(("open", function) for function in FILE_OPENS),
        *(("lookup", text) for text in DYNAMIC_LOOKUPS),
    }


def test_every_source_of_the_record_is_placed_in_exactly_one_table():
    """A source added to ``Sources`` has to be placed before the tests pass."""
    assert set(READ_SOURCES).isdisjoint(NON_READ_SOURCES)
    assert set(READ_SOURCES) | set(NON_READ_SOURCES) == SOURCE_FIELDS
    assert set(DIRECT_SOURCES) <= set(NON_READ_SOURCES)


def test_the_walk_covers_the_package_and_passes_the_other_sysctl_read():
    modules = {
        path.relative_to(PACKAGE_ROOT).as_posix() for path in PACKAGE_ROOT.rglob("*.py")
    }
    assert len(modules) > 100
    # The container-leftovers sweep reads kern.bootsessionuuid through the same ctypes
    # call, so the walk looks at real sysctl code and finds nothing owned in it.
    sweep = PACKAGE_ROOT / "interactions" / "container_leftovers.py"
    source = sweep.read_text(encoding="utf-8")
    assert "sysctlbyname" in source
    assert reads_of_the_owned_facts(source) == []


def test_a_planted_second_reader_is_found_in_a_planted_package(tmp_path):
    package = tmp_path / "pkg"
    (package / "utils").mkdir(parents=True)
    (package / "utils" / "host_facts.py").write_text(
        'FLAGS = "/proc/cpuinfo"\n', encoding="utf-8"
    )
    (package / "utils" / "other.py").write_text("VALUE = 1\n", encoding="utf-8")
    (package / "core").mkdir()
    (package / "core" / "second_reader.py").write_text(
        "def flags():\n"
        '    with open("/proc/cpuinfo", encoding="utf-8") as handle:\n'
        "        return handle.read()\n",
        encoding="utf-8",
    )
    (package / "core" / "windows.py").write_text(
        "def wow(kernel32):\n    return kernel32.IsWow64Process2\n", encoding="utf-8"
    )
    assert offenders(package, package / "utils" / "host_facts.py") == {
        "core/second_reader.py": [("/proc/cpuinfo", 2)],
        "core/windows.py": [("IsWow64Process2", 2)],
    }


def test_a_module_that_does_not_parse_fails_the_walk(tmp_path):
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")
    with pytest.raises(SyntaxError):
        offenders(tmp_path, tmp_path / "reader.py")


def test_a_planted_second_source_is_found_in_a_planted_package(tmp_path):
    package = tmp_path / "pkg"
    (package / "utils").mkdir(parents=True)
    # The reader may spell what no other module may: it is skipped.
    (package / "utils" / "host_facts.py").write_text(
        "import os\nRELEASE = os.uname().release\n", encoding="utf-8"
    )
    (package / "core").mkdir()
    (package / "core" / "wsl_check.py").write_text(
        "import os\n\n\ndef inside_wsl():\n"
        '    return "WSL_DISTRO_NAME" in os.environ\n',
        encoding="utf-8",
    )
    (package / "core" / "kernel.py").write_text(
        "import os\n\n\ndef release():\n    return os.uname().release\n",
        encoding="utf-8",
    )
    (package / "core" / "plain.py").write_text("VALUE = 1\n", encoding="utf-8")
    found = offenders(
        package, package / "utils" / "host_facts.py", second_sources_of_the_owned_facts
    )
    assert found == {
        "core/kernel.py": [("uname", 5)],
        "core/wsl_check.py": [("WSL_DISTRO_NAME", 5)],
    }
