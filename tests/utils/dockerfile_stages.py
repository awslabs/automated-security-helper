# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The stages of a Dockerfile: each stage's name, the base its ``FROM`` line builds it
on, and the lines that follow it.

One reader decides what a stage line is, so the tests that read the Dockerfile cannot
disagree about a spelling. A line the builder accepts, such as
``FROM --platform=$TARGETPLATFORM core AS ci``, is a stage to every one of them.

A ``FROM`` line may carry flags, spell ``AS`` in any case, be indented and name no
stage. A line that starts with the word ``from`` is a stage line only when it begins an
instruction. It is not one when it continues the instruction above it (``from=$x;`` in
a ``RUN`` whose line above ends in a backslash), and it is not one when it is a line of
a here-document body (``from pathlib import Path`` under ``RUN python3 - <<'PY'``).
Those lines stay in the body of the stage they sit in, and no stage starts on them.

Where the builder's rule is short, the reader follows it:

- A backslash at the end of a line continues the instruction on the next line. Inside
  a continued instruction a blank line or a comment line is skipped and the
  instruction goes on. A comment line never starts a continuation.
- Only ``RUN``, ``COPY`` and ``ADD`` (also after ``ONBUILD``) open here-documents. The
  marker is a word of its own: ``<<EOF``, ``<<-EOF``, ``<<'EOF'`` or ``<<"EOF"``, with
  a word made of letters, digits and underscores. A ``<<`` inside quotes, inside
  ``$((1<<3))`` or in a here-string (``<<<word``) is not one.
- A body ends at a line that is exactly the marker word. After ``<<-`` that line may
  start with tabs.
- A body that never ends is an error that names the marker word. Reading on would take
  every later stage for lines of the body.

Not followed: a parser directive that changes the escape character, and a marker word
with any other character in it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_FROM = re.compile(r"^\s*FROM\b", flags=re.IGNORECASE)
_STAGE_NAME = re.compile(r"[a-z][a-z0-9_.-]*")

# The instructions the builder lets open a here-document.
_HEREDOC_INSTRUCTION = re.compile(
    r"(?:ONBUILD\s+)?(?:RUN|COPY|ADD)\b", flags=re.IGNORECASE
)

# What opens a here-document: a marker that starts a word, ``<<EOF``, ``<<-EOF``,
# ``<<'EOF'`` or ``<<"EOF"``, with a file descriptor number allowed in front of it. A
# quoted string is matched whole as well, so a ``<<`` inside one is never read as a
# marker, and the ``<<`` of a here-string (``<<<word``) is not a marker either.
_MARKER_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_MARKER_OR_STRING = re.compile(
    rf"""
    (?<!\S) \d* << (?P<tabs>-?)
    (?: (?P<quote>["']) (?P<quoted>{_MARKER_NAME}) (?P=quote)
      | \\? (?P<bare>{_MARKER_NAME}) )
    | "(?:[^"\\]|\\.)*"
    | '[^']*'
    """,
    flags=re.VERBOSE,
)


@dataclass(frozen=True)
class DockerfileStage:
    """One stage: what its ``FROM`` line builds it on, as the line spells it with the
    flags left out (an image, or an earlier stage), and the lines that follow it."""

    base: str
    body: str


def _heredocs(instruction: str) -> list[tuple[str, bool]]:
    """The here-documents *instruction* opens, as (marker word, whether the closing
    line may start with tabs), in the order the builder reads their bodies."""
    found: list[tuple[str, bool]] = []
    if _HEREDOC_INSTRUCTION.match(instruction):
        for match in _MARKER_OR_STRING.finditer(instruction):
            word = match.group("quoted") or match.group("bare")
            if word:
                found.append((word, match.group("tabs") == "-"))
    return found


def _instruction_lines(text: str) -> list[tuple[str, bool]]:
    """Each physical line of *text*, with whether it begins an instruction.

    A line does not begin one when it continues the instruction above it, when it is a
    line of a here-document body, or when it is blank or a comment. A body that never
    ends raises, because reading on would turn every later line into a body line."""
    lines: list[tuple[str, bool]] = []
    awaiting: list[tuple[str, bool]] = []  # here-documents whose bodies come next
    parts: list[str] = []  # the instruction being read, one physical line at a time
    continued = False
    for line in text.splitlines():
        if awaiting:
            word, tabs = awaiting[0]
            if (line.lstrip("\t") if tabs else line) == word:
                awaiting.pop(0)
            lines.append((line, False))
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            # Inside a continued instruction the builder skips a blank line and a
            # comment and the instruction goes on. Outside one they begin nothing.
            lines.append((line, False))
            continue
        lines.append((line, not continued))
        if not continued:
            parts = []
        continued = stripped.endswith("\\")
        parts.append(stripped.removesuffix("\\"))
        if not continued:
            awaiting = _heredocs(" ".join(parts))
    if awaiting:
        word = awaiting[0][0]
        raise ValueError(f"the here-document {word!r} is never closed")
    return lines


def _name_and_base(line: str, index: int) -> tuple[str, str]:
    """What a ``FROM [--flag=value ...] image [AS name]`` line files its stage under,
    and what it builds the stage on, as written. The key is the name, folded to lower
    case as the builder folds it, or the position when the stage has none, which is how
    ``COPY --from=<n>`` refers to it."""
    if line.rstrip().endswith("\\"):
        raise ValueError(
            f"cannot name the stage of a FROM line that continues: {line!r}"
        )
    words = [word for word in line.split()[1:] if not word.startswith("--")]
    if len(words) == 1:
        return str(index), words[0]
    if len(words) == 3 and words[1].lower() == "as":
        name = words[2].lower()
        if _STAGE_NAME.fullmatch(name):
            return name, words[0]
    raise ValueError(f"cannot name the stage of {line!r}")


def read_dockerfile_stages(text: str) -> dict[str, DockerfileStage]:
    """``{stage key: its base and its lines}`` in file order. The key is the stage's
    name, folded to lower case, or its position when it has none. A commented-out FROM
    is not a stage, lines before the first FROM (the global ARGs) belong to none, and a
    FROM line the reader cannot name is refused, because its lines would be read as the
    stage before it."""
    bases: dict[str, str] = {}
    bodies: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line, begins_instruction in _instruction_lines(text):
        if begins_instruction and _FROM.match(line):
            key, base = _name_and_base(line, len(bodies))
            if key in bodies:
                raise ValueError(f"the stage {key!r} is named twice")
            bases[key] = base
            current = []
            bodies[key] = current
        elif current is not None:
            current.append(line)
    return {
        key: DockerfileStage(bases[key], "\n".join(lines))
        for key, lines in bodies.items()
    }


def dockerfile_stages(text: str) -> dict[str, str]:
    """``{stage key: the stage's lines}`` in file order, keyed as
    ``read_dockerfile_stages`` keys them."""
    return {key: stage.body for key, stage in read_dockerfile_stages(text).items()}


def dockerfile_stage_bases(text: str) -> dict[str, str]:
    """``{stage key: what its FROM line builds it on}`` for the same stages. The base
    is the image or the earlier stage's name as the line spells it, in the case it was
    written in."""
    return {key: stage.base for key, stage in read_dockerfile_stages(text).items()}
