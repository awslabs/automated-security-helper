# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The argv for every git command ASH runs itself.

ASH runs git inside the directory it scans, and that directory's ``.git/config``
is the repository's to write. Two of its settings make git start a program:

- ``core.fsmonitor``, which git runs whenever it refreshes the index. With git
  2.50.1, ``git status``, ``git ls-files`` and ``git diff`` against the working tree
  run it; ``git rev-parse --show-toplevel`` and ``git diff A...B`` do not.
- ``core.hooksPath``, the directory git runs hooks from: checkout, commit, merge
  and others run one.

A scan should start neither. ``-c`` on the command line outranks the repository's
config, so every command built here turns both off, whichever git subcommand it
runs. ``core.hooksPath=/dev/null`` names a path that holds no hook, so git finds
none and runs nothing.

The commands built here are ASH's own. A scanner starts git for itself, with no
``-c`` options, so every child ASH starts is given the same two settings, and
``safe.bareRepository=explicit``, as a ``GIT_CONFIG_COUNT`` block in its environment,
which git reads at the precedence of ``-c`` (:data:`GIT_SAFETY_CONFIG`,
:func:`with_git_safety_config`; ``subprocess_utils._spawn_env`` adds it).

A git a scanner starts to download a source the scanned repository names (trivy's
Terraform module fetch) is given :func:`git_unattended_environment` as well: no
system or global configuration, no credential helper or askpass program, no prompt,
and an ssh that uses no agent, key or configuration.

Not covered: what the git binary on ``PATH`` is, and settings that only matter to
commands ASH does not run (``core.sshCommand`` for a fetch, a diff driver for a
patch). ``tests/unit/utils/test_git_command.py`` checks that every git argv in the
package is built here.

``core.fsmonitor=false`` is a boolean to a git that has the built-in file system
monitor. A git from before it reads the value as the name of a hook command, so
there it starts the program named ``false`` on each index read instead of turning
the monitor off. That program is found through the ``PATH`` git is given, which
the scan-set helpers reduce to its anchored entries (``get_scan_set._git_environ``),
so one planted in the scanned tree is not reached; its exit status of 1 makes git
treat every file as possibly changed, which costs time and nothing else. The
option stays as it is: the argv tests and the MCP tool-surface golden pin it.
"""

from __future__ import annotations

import os
import sys
from typing import Mapping, Optional, Sequence, Union

#: The program name every git command ASH runs starts from, before a caller resolves
#: it to an absolute path (:func:`resolved_git`).
GIT_PROGRAM = "git"


def resolved_git() -> Optional[str]:
    """The git to run, as an absolute path, or None when there is none on PATH.

    The one resolver every helper that starts git goes through. Not the bare
    name: on Windows a program started by name is looked for in the working
    directory before PATH, and ASH usually runs from the repository it scans, so
    a ``git.exe`` committed to that repository would run. ``find_executable``
    answers only from anchored PATH entries and ASH's own directories, never from
    the working directory or the scanned tree. Imported where it is called, since
    ``subprocess_utils`` is a heavier module than this one.
    """
    from automated_security_helper.utils.subprocess_utils import find_executable

    return find_executable(GIT_PROGRAM)


#: How the output of a git command is decoded. git prints a path as the bytes of
#: its name, and Python reads a file name with the filesystem encoding, so the
#: output is decoded the way ``os.fsdecode`` decodes a name. That is UTF-8 on
#: Windows, where the locale's encoding is a code page such as cp1252 that would
#: turn a non-ASCII name into one that names no file, and the host's filesystem
#: encoding on POSIX, which a legacy locale (ISO-8859-1, EUC-JP) makes something
#: other than UTF-8. On Windows the constant is UTF-8 outright and not
#: ``sys.getfilesystemencoding()``: git for Windows prints UTF-8, and
#: ``PYTHONLEGACYWINDOWSFSENCODING=1`` (the PEP 529 opt-out) makes the filesystem
#: encoding ``mbcs``, a code page.
GIT_OUTPUT_ENCODING = (
    "utf-8" if sys.platform == "win32" else sys.getfilesystemencoding()
)

#: A byte that does not decode is kept as a surrogate, as Python keeps it in a
#: file name, so the str still names the file.
GIT_OUTPUT_ERRORS = "surrogateescape"


def decode_git_output(output: Union[bytes, str]) -> str:
    """*output* of a git command as text: ``GIT_OUTPUT_ENCODING``, ``surrogateescape``.

    For a reader of git's file names outside ``get_scan_set``, which decodes its
    own lookups. A str is returned as it is.
    """
    if isinstance(output, str):
        return output
    return output.decode(GIT_OUTPUT_ENCODING, GIT_OUTPUT_ERRORS)


#: Put before the subcommand in every git command ASH runs; see the module docstring.
GIT_SAFETY_OPTIONS: tuple[str, ...] = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
)


#: The settings of :data:`GIT_SAFETY_OPTIONS`, and one more, as git config entries for
#: the ``GIT_CONFIG_COUNT`` block that :func:`with_git_safety_config` writes into the
#: environment of a child. A scanner starts git on its own, with no ``-c`` options, and
#: that git reads the configuration of the repository it runs in; git reads this block
#: at the precedence of ``-c``, so it outranks that configuration.
#:
#: - ``core.fsmonitor=false`` and ``core.hooksPath=/dev/null``: as for ASH's own git
#:   commands, git starts no fsmonitor command and no hook.
#: - ``safe.bareRepository=explicit``: git uses a bare repository only when it is
#:   named (``--git-dir``, ``GIT_DIR``), never one it finds by walking up from the
#:   directory it runs in.
#:
#: A git that does not know a setting ignores it, and one that reads no
#: ``GIT_CONFIG_COUNT`` block is not protected by it.
GIT_SAFETY_CONFIG: tuple[tuple[str, str], ...] = (
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("safe.bareRepository", "explicit"),
)


def git_config_block(env: Mapping[str, str]) -> list[tuple[str, str]]:
    """The ``GIT_CONFIG_COUNT`` block of *env* as ``(key, value)`` pairs, in the order
    git applies them.

    Empty when *env* has no block, and when its block is not whole: a count that is
    not a number, or an index below it with no key or no value, which git refuses
    outright.
    """
    count = env.get("GIT_CONFIG_COUNT", "0")
    if not (count.isascii() and count.isdigit()):
        return []
    entries: list[tuple[str, str]] = []
    for index in range(int(count)):
        key = env.get(f"GIT_CONFIG_KEY_{index}")
        value = env.get(f"GIT_CONFIG_VALUE_{index}")
        if key is None or value is None:
            return []
        entries.append((key, value))
    return entries


def with_git_safety_config(env: Mapping[str, str]) -> dict[str, str]:
    """A copy of *env* whose ``GIT_CONFIG_COUNT`` block ends with the settings of
    :data:`GIT_SAFETY_CONFIG`.

    A block *env* already has stays as it is, and what is missing follows it: git reads
    the entries in order and a later entry for a key wins, so a value the caller set for
    one of these keys is outranked. A setting the block already holds, as its last
    entry for that key, is not written again, so the function can be applied to its own
    result. A name is matched without regard to case, as git does for a key without a
    subsection. A block that is not whole (:func:`git_config_block`) is replaced, so the
    count never covers an index with nothing at it.

    *env* is left as it was.
    """
    block = git_config_block(env)
    # What git reads for each key is the last entry that names it.
    effective = {key.lower(): value for key, value in block}
    missing = [
        (key, value)
        for key, value in GIT_SAFETY_CONFIG
        if effective.get(key.lower()) != value
    ]
    result = dict(env)
    if not missing:
        return result
    index = len(block)
    for key, value in missing:
        result[f"GIT_CONFIG_KEY_{index}"] = key
        result[f"GIT_CONFIG_VALUE_{index}"] = value
        index += 1
    result["GIT_CONFIG_COUNT"] = str(index)
    return result


#: ``GIT_CONFIG_COUNT`` entries for a git that downloads a source and has nobody to
#: ask. An empty ``credential.helper`` clears the helpers every configuration level
#: lists, and an empty ``core.askPass`` names no program to ask for a password.
GIT_UNATTENDED_CONFIG: tuple[tuple[str, str], ...] = (
    ("credential.helper", ""),
    ("core.askPass", ""),
)

#: The ssh command of a git that downloads a source: no ssh configuration file, no
#: agent, no key (``IdentitiesOnly`` with an identity file that is ``none``), no
#: shared connection, no prompt (``BatchMode``), and a host key that must already be
#: known, with no file of known hosts to know it from.
GIT_UNATTENDED_SSH_COMMAND = " ".join(
    [
        "ssh",
        "-F",
        os.devnull,
        "-o BatchMode=yes",
        "-o IdentitiesOnly=yes",
        "-o IdentityFile=none",
        "-o IdentityAgent=none",
        "-o GSSAPIAuthentication=no",
        "-o ControlPath=none",
        "-o StrictHostKeyChecking=yes",
        f"-o UserKnownHostsFile={os.devnull}",
    ]
)


def git_unattended_environment() -> dict[str, str]:
    """The settings of a git that downloads a source, as environment variables.

    For a tool that runs the host's git on an address the scanned repository chose.
    The git it starts reads no system configuration (``GIT_CONFIG_NOSYSTEM``) and no
    global one (``GIT_CONFIG_GLOBAL``), runs no credential helper or askpass program
    (:data:`GIT_UNATTENDED_CONFIG`, as a ``GIT_CONFIG_COUNT`` block), does not prompt
    on a terminal (``GIT_TERMINAL_PROMPT``) and starts ssh as
    :data:`GIT_UNATTENDED_SSH_COMMAND` says. The block is written at index 0:
    :func:`with_git_safety_config` puts the safety settings after it, in the
    ``_spawn_env`` of every child, so they still follow.
    """
    env = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_SSH_COMMAND": GIT_UNATTENDED_SSH_COMMAND,
        "GIT_CONFIG_COUNT": str(len(GIT_UNATTENDED_CONFIG)),
    }
    for index, (key, value) in enumerate(GIT_UNATTENDED_CONFIG):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    return env


def git_argv(*args: str, program: Union[str, Sequence[str]] = GIT_PROGRAM) -> list[str]:
    """``[*program, *GIT_SAFETY_OPTIONS, *args]``: a git command for ``subprocess``.

    The options go before the subcommand, where git reads them and where they
    outrank the repository's config: ``-c core.fsmonitor=false``, so refreshing
    the index starts no fsmonitor command, and ``-c core.hooksPath=/dev/null``, so
    git finds no hook to run. Nothing else in *args* is changed or checked.

    ``program`` is the git to run: the absolute path :func:`resolved_git` gives a
    caller that starts the command itself, so that Windows does not look for git
    in the working directory first; or the bare name, for a caller whose spawn
    helper resolves ``argv[0]`` on its own (``subprocess_utils.spawn_run``). A
    sequence is the program followed by what must come before the options, such
    as a stand-in script run through its interpreter. This function only builds
    the argv; it resolves nothing, so it can be called where no git is installed.
    """
    prefix = [program] if isinstance(program, str) else list(program)
    return [*prefix, *GIT_SAFETY_OPTIONS, *args]
