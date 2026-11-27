# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Module containing the JupyterConverter implementation."""

import errno
import glob
import hashlib
import json
import re
import shutil
import subprocess  # nosec B404 — DEVNULL and the errors of nbconvert's runs; spawns go through the runners below
import tempfile
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from typing import (
    Annotated,
    Any,
    ClassVar,
    ContextManager,
    Dict,
    Iterator,
    List,
    Literal,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from pydantic import Field, PrivateAttr

from automated_security_helper.models.core import (
    IgnorePathWithReason,
    ignore_paths_that_skip_scanning,
)
from automated_security_helper.base.converter_plugin import (
    ConverterPluginBase,
    ConverterPluginConfigBase,
)

from automated_security_helper.base.options import (
    ConverterOptionsBase,
    tool_version_constraint,
)
from automated_security_helper.base.uv_tool_mixin import (
    _tool_name,
    deferred_tool_version_probes,
)
from automated_security_helper.plugins.decorators import ash_converter_plugin
from automated_security_helper.utils.get_scan_set import (
    honors_ignore_files,
    scan_set,
)
from automated_security_helper.utils.log import ASH_LOGGER, NO_MARKUP
from automated_security_helper.utils.repeated_keys import (
    RepeatedKeyError,
    loads_refusing_repeated_keys,
)
from automated_security_helper.utils.normalizers import get_normalized_filename
from automated_security_helper.utils.suppression_matcher import (
    active_ignore_paths,
    ignore_path_matches,
)
from automated_security_helper.core.cancellation import ScanCancelled
from automated_security_helper.models.vocab import FailureKind
from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.utils.sandbox.scope import (
    SandboxUnavailable,
    active_scope,
    plugin_probe_scope,
    sandbox_requested,
    sandbox_scope,
    scanner_sandbox_scope,
)
from automated_security_helper.utils.scan_output_dirs import record_converted_sources
from automated_security_helper.utils.scanned_tree import (
    TreeInputRefused,
    refusal_reason,
    relative_display,
)
from automated_security_helper.utils.subprocess_utils import (
    child_environ,
    could_not_stop_sentence,
    lookup_for_scan,
    run_ended_with_the_server,
    run_succeeded,
    signal_death,
    signal_ending,
    spawn_run,
    spawn_run_failure_after_the_start,
)
from automated_security_helper.utils.error_text import text_without_values
from automated_security_helper.utils.pre_installed_tool import (
    ANSI_ESCAPE,
    ToolInstallStatus,
)
from automated_security_helper.utils.terminal_text import shown_on_one_line

#: The name nbconvert is given the staged copy under, and the name it writes its
#: output under. Not the notebook's own name: nbconvert expands each notebook
#: argument with ``glob.glob``, so ``[x].ipynb`` matches only ``x.ipynb``, and it
#: passes the output name through ``str.format``, which a ``{`` in it breaks. ASH
#: names the converted file after the original notebook itself.
_STAGED_NAME = "notebook"

#: A ``language_info.file_extension`` the copy keeps. nbconvert's generic script
#: exporter appends the notebook's value to the output name, so one holding a path
#: separator or ``..`` would place the output outside the directory it was given.
_PLAIN_EXTENSION = re.compile(r"\.[A-Za-z0-9_+-]{1,16}")

#: The structure the notebook format gives a path through a notebook, place by
#: place: all a failed input's reason shows of where a key repeats. A place maps
#: each member name the format defines there to the place of that member's value.
#: ``None`` is a value with no format structure under it: a number, text, or an
#: object whose keys are the notebook author's own (cell metadata, an output's
#: data, widget state), which can be a token or an id. The names are those in
#: nbformat's JSON schemas for notebook format 4 and, where format 3 differs,
#: format 3: the notebook (format 3 keeps its cells under ``worksheets``), the
#: notebook's ``metadata``, a description of the kernel (``kernelspec`` and
#: ``language_info`` share the names listed), a worksheet, a cell (a format 3 code
#: cell keeps its text under ``input`` and its number under ``prompt_number``) and
#: an output.
_AT_NOTEBOOK = "notebook"
_AT_NOTEBOOK_METADATA = "notebook metadata"
_AT_KERNEL = "kernel description"
_AT_WORKSHEET = "worksheet"
_AT_CELL = "cell"
_AT_OUTPUT = "output"
_IN_CELLS = "cell list"
_IN_WORKSHEETS = "worksheet list"
_IN_OUTPUTS = "output list"
_NOTEBOOK_PLACES: Dict[str, Dict[str, Optional[str]]] = {
    _AT_NOTEBOOK: {
        "cells": _IN_CELLS,
        "worksheets": _IN_WORKSHEETS,
        "metadata": _AT_NOTEBOOK_METADATA,
        "nbformat": None,
        "nbformat_minor": None,
    },
    _AT_NOTEBOOK_METADATA: {"kernelspec": _AT_KERNEL, "language_info": _AT_KERNEL},
    _AT_KERNEL: dict.fromkeys(
        ("name", "language", "display_name", "file_extension", "nbconvert_exporter")
    ),
    _AT_WORKSHEET: {"cells": _IN_CELLS, "metadata": None},
    _AT_CELL: {
        "cell_type": None,
        "id": None,
        "source": None,
        "input": None,
        "metadata": None,
        "outputs": _IN_OUTPUTS,
        "attachments": None,
        "execution_count": None,
        "prompt_number": None,
    },
    _AT_OUTPUT: {
        "output_type": None,
        "name": None,
        "text": None,
        "data": None,
        "metadata": None,
        "ename": None,
        "evalue": None,
        "traceback": None,
    },
}
#: The lists the format defines, each with the place of one of its items. A number
#: right inside one is a position in the list.
_NOTEBOOK_LISTS: Dict[str, str] = {
    _IN_CELLS: _AT_CELL,
    _IN_WORKSHEETS: _AT_WORKSHEET,
    _IN_OUTPUTS: _AT_OUTPUT,
}
#: The most digits a position in one of those lists is shown with. A path writes a
#: position in a list and an object key made of digits the same way, so the length
#: is all that tells them apart: a list of a notebook the converter reads (at most
#: ``_NOTEBOOK_MAX_BYTES``, and two bytes at least for an item and its comma) has
#: fewer than 10 ** 9 items.
_MAX_POSITION_DIGITS = 9
#: What a failed input's reason shows in place of a key or a path segment that is
#: not at a place the notebook format defines.
_WITHHELD = "withheld"
#: The most path segments a failed input's reason shows for where a key repeats; a
#: longer path says how many levels it leaves out.
_MAX_POINTER_SEGMENTS = 6


def _is_position(segment: str) -> bool:
    """Whether a path segment reads as a position in a list: ASCII digits, at most
    ``_MAX_POSITION_DIGITS`` of them."""
    digits = segment.isascii() and segment.isdigit()
    return digits and len(segment) <= _MAX_POSITION_DIGITS


def _shown_at(place: Optional[str], segment: str) -> Tuple[str, Optional[str]]:
    """What a path shows for *segment* inside the object or list at *place*, and
    the place of the value under it.

    The segment is shown when the notebook format defines it there: a member name
    of a place that holds members, or a position in a list. Any other segment is
    ``withheld`` and has no place, so every segment below it is ``withheld`` too.
    """
    if place is None:
        return _WITHHELD, None
    if place in _NOTEBOOK_LISTS:
        if _is_position(segment):
            return segment, _NOTEBOOK_LISTS[place]
        return _WITHHELD, None
    members = _NOTEBOOK_PLACES.get(place, {})
    if segment in members:
        return segment, members[segment]
    return _WITHHELD, None


def _repeat_reason(repeated: RepeatedKeyError) -> str:
    """Where a notebook writes a key twice, in ASH's own words.

    The path from the top of the notebook to the object that holds the key is read
    a segment at a time. A segment is shown only where the notebook format defines
    it (``_NOTEBOOK_PLACES``):

    - at the top of the notebook: ``cells``, ``worksheets``, ``metadata``,
      ``nbformat`` and ``nbformat_minor``;
    - in the notebook's ``metadata``: ``kernelspec`` and ``language_info``, and in
      each of those ``name``, ``language``, ``display_name``, ``file_extension``
      and ``nbconvert_exporter``;
    - in a worksheet: ``cells`` and ``metadata``;
    - in a cell: ``cell_type``, ``id``, ``source``, ``input``, ``metadata``,
      ``outputs``, ``attachments``, ``execution_count`` and ``prompt_number``;
    - in an output: ``output_type``, ``name``, ``text``, ``data``, ``metadata``,
      ``ename``, ``evalue`` and ``traceback``;
    - directly inside a list of the format (the notebook's ``cells`` and
      ``worksheets``, a worksheet's ``cells``, a cell's ``outputs``): a position,
      which is ASCII digits, at most ``_MAX_POSITION_DIGITS`` of them.

    The first segment that is not at such a place is shown as ``withheld``, and so
    is every segment after it: an object the notebook's author keyed (cell
    metadata, widget state, an output's data) holds no format structure, whatever
    its keys are called, and its keys can be a token or an id. The repeated key is
    shown only when it is one of the names listed for the place of the object that
    holds it, and as ``withheld`` otherwise. A path of more than
    ``_MAX_POINTER_SEGMENTS`` segments is shown to that depth and says how many
    levels lie below it.

    A path writes a position and an object key made of digits the same way. So
    where a notebook writes one of the format's lists as an object, its keys of up
    to ``_MAX_POSITION_DIGITS`` digits read as positions and are shown.
    """
    segments = repeated.pointer.split("/")[1:] if repeated.pointer else []
    place: Optional[str] = _AT_NOTEBOOK
    names: List[str] = []
    for segment in segments:
        name, place = _shown_at(place, segment)
        names.append(name)
    members = _NOTEBOOK_PLACES.get(place, {}) if place is not None else {}
    key = repeated.key if repeated.key in members else _WITHHELD
    if not segments:
        return f"key '{key}' appears more than once at the top level"
    shown = names[:_MAX_POINTER_SEGMENTS]
    path = "".join(f"/{name}" for name in shown)
    below = len(names) - len(shown)
    if below:
        where = f"{below} level{'' if below == 1 else 's'} below {path}"
    else:
        where = f"at {path}"
    return f"key '{key}' appears more than once in the object {where}"


#: nbformat's line when a notebook nbconvert read does not validate; nbconvert logs it
#: and converts the notebook anyway, leaving out what it cannot render.
_NBFORMAT_INVALID = "Notebook JSON is invalid"
#: How nbformat's report places the error: a line of its own that starts with ``On
#: instance`` and the path from the notebook down, ``On instance['cells'][3]['source']:``.
#: Anchored to the start of a line, so a printed value that holds the same text, a
#: code cell that reads ``nb['cells'][3]`` say, is not read as a place.
_NBFORMAT_PLACE = re.compile(r"^On instance(?:\['cells'\]\[(\d{1,9})\])?", re.MULTILINE)


class _InvalidReport(NamedTuple):
    """Where nbformat's report in nbconvert's stderr places the error, and nothing
    else of the report: its text quotes the offending value."""

    cells: Tuple[int, ...]
    """The cells it names, by the number nbformat gives each (``/cells/N``), in
    the order it names them."""
    elsewhere: bool
    """It names a place that is not in a cell."""


def _invalid_report(stderr: object) -> Optional[_InvalidReport]:
    """The places nbformat's report in nbconvert's stderr names, or None when
    nbconvert reported no validation error.

    nbformat raises the first error it finds, so the report names one place in
    general, and it is the first, not every place the notebook is invalid at.
    """
    if not isinstance(stderr, str) or _NBFORMAT_INVALID not in stderr:
        return None
    cells: List[int] = []
    elsewhere = False
    for found in _NBFORMAT_PLACE.finditer(stderr):
        if found.group(1) is None:
            elsewhere = True
        elif int(found.group(1)) not in cells:
            cells.append(int(found.group(1)))
    return _InvalidReport(tuple(cells), elsewhere)


#: The cell types the notebook format defines for text and not for code: markdown
#: and raw cells, and the heading cell format 3 adds. nbconvert writes such a cell as
#: comments or leaves it out, whichever the exporter does, so a converted file that
#: lacks one has lost no code.
_TEXT_CELL_TYPES = ("markdown", "raw")
_TEXT_CELL_TYPES_FORMAT_3 = (*_TEXT_CELL_TYPES, "heading")
#: The start of a line of a code cell that the python exporter rewrites and does not
#: copy: an IPython magic (``%``) or shell escape (``!``) becomes a ``get_ipython()``
#: call, so the line is not looked for as it is written. A code cell whose first line
#: starts ``%%`` is a cell magic, which the exporter writes as one call, so the cell is
#: not checked. Only a code cell is rewritten this way: nbconvert writes no other cell
#: that may hold code, so the lines of one are looked for as they are written.
_REWRITTEN_LINE_START = ("%", "!")
_CELL_MAGIC_START = "%%"
#: The most cells a reason or a warning names; a longer list says how many more.
_MAX_LISTED_CELLS = 10
#: The sentence a reason or a warning adds when nbformat numbered the cells after
#: an upgrade, so the number is not the cell's place in the file.
_UPGRADED_COUNT = (
    "; nbformat numbers the cells of a format 3 notebook as they are after "
    "nbconvert upgrades it, which gathers the cells of every worksheet in one list"
)


def _cells_as_nbformat_counts(notebook: Dict[str, Any]) -> Tuple[List[Any], bool]:
    """The notebook's cells in the order nbformat numbers them, and whether it
    numbers them after upgrading the notebook from format 3.

    nbconvert reads every notebook as format 4. A format 4 file keeps its cells in
    its ``cells`` list. An older one keeps them under ``worksheets``, and the
    upgrade gathers the cells of every worksheet into one list, so the number
    nbformat gives a cell is its place in that list.
    """
    version = notebook.get("nbformat")
    worksheets = notebook.get("worksheets")
    if (isinstance(version, int) and version >= 4) or not isinstance(worksheets, list):
        cells = notebook.get("cells")
        return (cells if isinstance(cells, list) else []), False
    gathered: List[Any] = []
    for worksheet in worksheets:
        if isinstance(worksheet, dict) and isinstance(worksheet.get("cells"), list):
            gathered.extend(worksheet["cells"])
    return gathered, True


def _cell_may_hold_code(cell: Any, upgraded: bool) -> bool:
    """Whether a converted file that lacks ``cell`` could have lost code: every cell
    but one of a type the notebook format defines for text.

    A cell with a type the format does not define, or none, counts: nbconvert leaves
    such a cell out whatever its source holds, and the source may be code.
    ``upgraded`` is a cell of a format 3 notebook, which also defines heading cells.
    """
    if not isinstance(cell, dict):
        return True
    kind = cell.get("cell_type")
    types = _TEXT_CELL_TYPES_FORMAT_3 if upgraded else _TEXT_CELL_TYPES
    return not (isinstance(kind, str) and kind in types)


def _source_lines(cell: Any, upgraded: bool) -> Optional[List[str]]:
    """The non-blank lines of a cell's source, each stripped, or None when the cell
    has no source that is text: it is not an object, or its source is neither a
    string nor a list of strings. ``upgraded`` is a cell of a format 3 notebook,
    whose code cells keep their text under ``input``.
    """
    if not isinstance(cell, dict):
        return None
    code = cell.get("cell_type") == "code"
    text = cell.get("input" if upgraded and code else "source")
    if isinstance(text, list) and all(isinstance(part, str) for part in text):
        text = "".join(text)
    if not isinstance(text, str):
        return None
    return [line.strip() for line in text.splitlines() if line.strip()]


def _cells_missing_from(converted: str, cells: List[Any], upgraded: bool) -> List[int]:
    """The numbers of the cells that may hold code and whose source is not in
    ``converted``, the text of the converted file.

    A cell's source is in the file when each non-blank line of it, stripped, is a
    line of the file, as many times as the cells write it: two cells that write one
    line need it twice, so a cell nbconvert left out is not covered by another
    cell's copy of its lines. A cell that has no source that is text is never in the
    file. Every cell is checked, whether or not nbformat's report names it, because
    the report names only the first error it finds. The lines of the file are
    counted once and each cell takes its own, so the work is linear in the notebook
    and the converted file together.

    What the exporter writes differently by design is not counted as missing:

    - A markdown or raw cell, and a format 3 heading cell, is not looked for
      (``_TEXT_CELL_TYPES``): the python exporter writes markdown as comments and a
      raw cell by its mimetype, and another exporter can leave them out. They hold
      text, not code.
    - In a code cell, a line that starts with ``%`` or ``!`` is not looked for, and a
      cell whose first line starts with ``%%`` is not checked
      (``_REWRITTEN_LINE_START``): the python exporter rewrites an IPython magic or
      shell escape into a ``get_ipython()`` call, so the line is not in the file as
      written. This is for code cells only. A cell of a type the format does not
      define, or of none, is a cell nbconvert never writes, so it rewrote nothing in
      it: every line of such a cell, ``%`` and ``!`` lines and a ``%%`` first line
      included, is looked for as written.
    """
    lines_of_file = (line.strip() for line in converted.splitlines())
    available = Counter(line for line in lines_of_file if line)
    missing: List[int] = []
    for index, cell in enumerate(cells):
        if not _cell_may_hold_code(cell, upgraded):
            continue
        lines = _source_lines(cell, upgraded)
        if lines is None:
            missing.append(index)
            continue
        # Only a code cell is rewritten: the lines of any other cell that may hold
        # code are looked for as written.
        is_code = cell.get("cell_type") == "code"
        if is_code and lines and lines[0].startswith(_CELL_MAGIC_START):
            continue
        needed = Counter(
            line
            for line in lines
            if not (is_code and line.startswith(_REWRITTEN_LINE_START))
        )
        if all(available[line] >= count for line, count in needed.items()):
            available.subtract(needed)
        else:
            missing.append(index)
    return missing


def _cell_places(indexes: Sequence[int]) -> str:
    """``/cells/N`` for each of the first ``_MAX_LISTED_CELLS`` numbers, then how many
    more there are."""
    listed = ", ".join(f"/cells/{index}" for index in indexes[:_MAX_LISTED_CELLS])
    more = len(indexes) - _MAX_LISTED_CELLS
    return f"{listed} and {more} more" if more > 0 else listed


#: The most bytes of UTF-8 the folded part of a converted file's name may take.
#: A file name is 255 bytes at most on the common filesystems; the rest of the
#: name is "-converted", the exporter's extension and, where one is added, the
#: digest. See _output_base.
_OUTPUT_NAME_MAX_BYTES = 200
#: How many characters of the notebook path's SHA-256 tell two outputs apart.
_OUTPUT_DIGEST_CHARS = 12

#: The most bytes of a notebook the converter reads. A notebook is read whole into
#: ASH's own process, decoded and parsed before nbconvert sees its copy, and with
#: no bound one very large .ipynb (embedded outputs run to hundreds of megabytes)
#: could take the scan's memory. One past this many bytes is recorded as an input
#: error, which a reviewed suppression can accept, and nbconvert is not launched
#: on it. The same bound as the archive converter's default max_member_bytes.
_NOTEBOOK_MAX_BYTES = 256 * 1024 * 1024

#: Language names nbconvert's python exporter is for: ``python`` and its spellings
#: with a version (``python3``, ``python3.12``), compared lowercased. The generic
#: script exporter leaves a Python notebook's IPython magics in the output as
#: they are, so a notebook that names its language this way is exported as Python.
_PYTHON_LANGUAGE = re.compile(r"python[0-9.]*")

#: The errno values of a launch the OS refused, as against a run that failed
#: after nbconvert started: the program is missing or not executable, its
#: working directory is not one, its arguments do not fit, or no process could be
#: made. An OSError with another code came from the run itself. The codes tell a
#: launch from a run only for an error whose call recorded no start: ENOMEM and
#: EAGAIN are what a refused fork gives, and reading nbconvert's output can give
#: the same codes once the process exists. An error raised after the start is a
#: failed run whatever its code (_run_nbconvert).
_LAUNCH_ERRNOS = frozenset(
    {
        errno.ENOENT,
        errno.EACCES,
        errno.EPERM,
        errno.ENOEXEC,
        errno.ENOTDIR,
        errno.E2BIG,
        errno.ENOMEM,
        errno.EAGAIN,
    }
)


class _NbconvertNotRun(Exception):
    """nbconvert was not run on a notebook, for the reason given.

    Its message is ASH's own and quotes nothing from the notebook, so the failed
    input records it in full, where any other error is recorded by its type only.
    """


class _NbconvertTimedOut(subprocess.TimeoutExpired):
    """nbconvert did not finish in time on the uv route, with what the runner's
    TimedOutProcess knows about the stop: whether ASH's stop ended it
    (``could_not_stop``) and the pid the reason names when it did not. The direct
    route raises subprocess's own TimeoutExpired; convert() reads both, and a
    failed input whose nbconvert may still be running says so.
    """

    def __init__(
        self,
        cmd: Any,
        timeout: float,
        output: Any = None,
        stderr: Any = None,
        could_not_stop: bool = False,
        could_not_stop_pid: Optional[int] = None,
    ) -> None:
        super().__init__(cmd, timeout, output, stderr)
        self.could_not_stop = could_not_stop
        self.could_not_stop_pid = could_not_stop_pid


class _FoundNbconvert(NamedTuple):
    """The dependency check's answer about a jupyter-nbconvert to run directly.

    ``path`` and ``version`` for a copy whose nbconvert satisfies the
    converter's requirement, with ``reason`` and ``detail`` None. For a copy
    that does not, ``path`` is None, ``reason`` says why without naming the
    copy (it reaches the results), and ``detail`` says the same with the
    copy's host path, for the caller's log: whether the refusal is detail or
    a failure is the caller's call, so the caller picks the level too.
    """

    path: Optional[str]
    reason: Optional[str]
    detail: Optional[str]
    version: Optional[str]


def _first_line(text: object) -> str:
    """``text``'s first line that is not blank, stripped; "" for none."""
    if not isinstance(text, str):
        return ""
    return next((line.strip() for line in text.splitlines() if line.strip()), "")


def _parse_notebook(
    content: bytes,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """``content``'s parsed notebook and None, or None and why it is not one.

    Decided from the copy before nbconvert runs, so a file that was never a
    notebook (malformed JSON, a Git LFS pointer, a fixture stub) is recorded as
    an input error, which a reviewed suppression can accept, rather than a tool
    failure, which nothing can. The reason is ASH's own words and quotes no value
    from the file: a failed input's reason reaches the results and the reports.
    A notebook that writes a key twice, at any depth, is refused with where the
    key repeats, since readers disagree on which of the two values is the
    notebook's. The key and the path to its object are shown only as far as the
    notebook format defines them, place by place from the top of the notebook
    (``_repeat_reason`` says exactly what is shown): any other key, and every path
    segment from the first one that is not at such a place, is shown as
    ``withheld``, since a key inside cell metadata, widget state or an output can
    be a token or an id.

    The structure check follows the declared nbformat version, because nbconvert
    reads every version with ``as_version=4``: a version 4 or later file keeps
    its cells at the top level, and version 3 and earlier files keep them under
    ``worksheets[].cells``, which the read upgrades and converts. A dict with
    neither list is a notebook under no version. Anything else structural is
    left to nbconvert: a false pass here costs only the tool-failure
    classification the file had before this check, while a false reject fails a
    convertible notebook with no tool at fault.

    The parsed object is returned so the file is read once: staging reads the
    notebook's language from it rather than parsing the content again.
    """
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None, "its text is not UTF-8"
    try:
        notebook = loads_refusing_repeated_keys(text)
    except RepeatedKeyError as repeated:
        # Readers disagree on a notebook that writes a key twice: json.loads and
        # nbformat keep the last, a reader that keeps the first gets other cells.
        # Where the key repeats names the place; no value is quoted, and neither is
        # a key or a path segment the notebook format does not define at its place.
        return None, _repeat_reason(repeated)
    except ValueError:
        return None, "its text is not JSON"
    except RecursionError:
        # json.loads recurses once per nesting level, so a file of thousands of
        # nested brackets raised out of here and was recorded as a tool failure,
        # which no suppression can accept; it is an input error like any other
        # file that is not a notebook.
        return None, "its JSON is nested too deeply to read"
    if not isinstance(notebook, dict):
        return None, "its JSON is not an object"
    version = notebook.get("nbformat")
    if isinstance(version, int) and version >= 4:
        if not isinstance(notebook.get("cells"), list):
            return None, "it has no cells list"
    elif not isinstance(notebook.get("cells"), list) and not isinstance(
        notebook.get("worksheets"), list
    ):
        return None, "it has no cells or worksheets list"
    return notebook, None


def _notebook_language(notebook: Dict[str, Any]) -> Optional[str]:
    """The notebook's language, lowercased, or None when it names none.

    ``metadata.language_info.name`` first, then ``metadata.kernelspec.language``:
    a notebook never executed, or one whose ``language_info`` a tool stripped,
    carries only the kernelspec, and reading the first alone exported such an R
    or Julia notebook with the python exporter, to a ``.py`` of code that is not
    Python.
    """
    metadata = notebook.get("metadata")
    if not isinstance(metadata, dict):
        return None
    for section, key in (("language_info", "name"), ("kernelspec", "language")):
        block = metadata.get(section)
        if isinstance(block, dict):
            value = block.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip().lower()
    return None


def _is_uv_error(stderr: object) -> bool:
    """Whether ``uv tool run`` failed itself, before nbconvert ran.

    uv reports its own errors on stderr either as ``error: ...`` or, for a tool it
    cannot resolve (offline with nbconvert not in its cache, for one), as a
    diagnostic that starts with a multiplication sign, and it can print
    ``warning:`` lines ahead of either. nbconvert's own failures start with a
    traceback or ``[NbConvertApp]``, and an ``error:`` line later in them is
    nbconvert's. Judged by the first line that is not blank and is not one of
    uv's leading warnings, with color codes stripped first: under FORCE_COLOR
    uv colors its prefixes even into a pipe.
    """
    if not isinstance(stderr, str):
        return False
    for line in stderr.splitlines():
        text = ANSI_ESCAPE.sub("", line).strip()
        if not text or text.startswith("warning:"):
            continue
        return text.startswith(("error:", "\N{MULTIPLICATION SIGN}"))
    return False


class JupyterConverterConfigOptions(ConverterOptionsBase):
    tool_version: Annotated[
        str | None,
        tool_version_constraint("converters.jupyter.options.tool_version"),
        Field(
            description="Version constraint for nbconvert tool installation (e.g., '>=7.16.0'). If not specified, the latest version will be installed."
        ),
    ] = ">=7.16.0,<8.0.0"
    install_timeout: Annotated[
        int,
        Field(description="Timeout in seconds for tool installation (default: 300)"),
    ] = 300


class JupyterConverterConfig(ConverterPluginConfigBase):
    """Jupyter Notebook (.ipynb) to Python converter configuration."""

    name: Literal["jupyter"] = "jupyter"
    enabled: bool = True
    options: Annotated[
        JupyterConverterConfigOptions,
        Field(description="Configure Jupyter Notebook converter"),
    ] = JupyterConverterConfigOptions()


@ash_converter_plugin
class JupyterConverter(ConverterPluginBase[JupyterConverterConfig]):
    """Converter implementation for Jupyter notebooks security scanning."""

    display_name = "Jupyter"
    docs_summary = "turns each notebook into a Python script with jupyter-nbconvert"

    # How the dependency check chose to run nbconvert: "uv" (`uv tool run` with
    # this converter's requirement) or "direct" (the jupyter-nbconvert it verified,
    # by that path, kept in _nbconvert_path). None before a check. A conversion
    # launches only that one.
    _nbconvert_route: Optional[str] = PrivateAttr(default=None)
    _nbconvert_path: Optional[str] = PrivateAttr(default=None)
    # What nbformat's report placed on the run the uv route just made, for
    # _run_nbconvert to hand back (_execute_nbconvert_via_uv answers only whether
    # nbconvert ran). None when it reported nothing.
    _nbformat_report: Optional[_InvalidReport] = PrivateAttr(default=None)

    # nbconvert converts a staged copy of one notebook, so under a sandbox it may not
    # read the scanned tree or the output directory, only that copy and its tools.
    sandbox_requirements: ClassVar[SandboxRequirements] = SandboxRequirements(
        staged_input_only=True
    )

    def model_post_init(self, context):
        if self.config is None:
            self.config = JupyterConverterConfig()

        self.command = "jupyter-nbconvert"
        self.uv_tool_package_name = "nbconvert"
        self.use_uv_tool = True  # Enable UV tool execution

        # Set up explicit UV tool installation commands
        self._setup_uv_tool_install_commands()

        super().model_post_init(context)

        # Construction starts nothing. The version probe runs nbconvert (`uv tool
        # run --from nbconvert`, which resolves and downloads it), so it is only
        # RECORDED here, as the mixin records every probe inside
        # deferred_tool_version_probes, and run by the dependency check once a
        # notebook needs nbconvert (_validate_dependencies, inside _probe_scope,
        # so under a sandbox it runs sandboxed as a scanner's probe does). The
        # convert phase enters the same block around construction; a converter
        # built outside a scan (a test, the MCP server, `ash dependencies`) used
        # to probe at once, which reached uv and the index for a tool the run
        # might never need. The spec the probe resolves under is _uv_from_spec,
        # the requirement the check reads, so it reports the version that runs.
        with deferred_tool_version_probes():
            self.tool_version = self._get_uv_tool_version(_tool_name(self))

    def _probe_scope(self) -> ContextManager[Optional[SandboxUnavailable]]:
        """Sandbox this converter's probes, unless a caller already confined them.

        nbconvert is a third-party tool, and its version probe and dependency check
        start it. ``plugin_probe_scope`` runs those sandboxed under a sandbox, writing
        only to a throwaway directory, and refuses them when the sandbox cannot be
        provided. The convert phase enters the same scope around this converter; one
        entered here as well would only add a second throwaway directory.
        """
        if active_scope() is not None:
            return nullcontext()
        return plugin_probe_scope(self, self.context)

    def _get_tool_version_constraint(self) -> Optional[str]:
        """Get version constraint for nbconvert installation.

        Returns:
            Version constraint string for nbconvert (e.g., ">=7.16.0") or None for latest
        """
        return self.config.options.tool_version

    def _get_tool_package_extras(self) -> Optional[List[str]]:
        """Get package extras for nbconvert installation.

        Returns:
            List of package extras needed for nbconvert. Should be nothing needed by
            default for script export.
        """
        return []

    def _uv_from_spec(self) -> Optional[str]:
        """The one ``--from`` spec every nbconvert environment resolves under.

        The version probe, the install refreshes and the run share it, so they
        resolve one environment and the reported ``tool_version`` is the version
        that runs. Built from the package (``nbconvert``), not the command: the
        mixin's default builds from ``self.command``, and ``jupyter-nbconvert``
        names no package.
        """
        from automated_security_helper.utils.pre_installed_tool import (
            build_requirement,
        )

        return build_requirement(
            self.uv_tool_package_name or "nbconvert",
            self._get_tool_package_extras(),
            self._get_tool_version_constraint(),
        )

    def _shown_uv_from_spec(self) -> Optional[str]:
        """The requirement as a message shows it: with a constraint the config
        read from the environment as the placeholder (text_without_values),
        since reasons reach the results and ash.log is a sink. The resolved
        form (_uv_from_spec) is for uv alone. Redacted with
        ``_values_to_redact()``, as the base classes' lines are: the union
        keeps the config's values when a plugin's own ``_environment_values()``
        returns fewer than the config read."""
        requirement = self._uv_from_spec()
        if requirement is None:
            return None
        from automated_security_helper.utils.error_text import text_without_values

        return text_without_values(requirement, self._values_to_redact())

    def _get_tool_with_dependencies(self) -> Optional[List[str]]:
        """Get additional dependencies to install with nbconvert.

        Returns:
            List of additional dependencies needed for nbconvert (jupyter for CLI access)
        """
        return ["jupyter"]

    def validate_plugin_dependencies(self) -> bool:
        """Whether nbconvert can run, and the way a conversion runs it.

        Ready only with a way to run nbconvert that can be vouched for: uv, with
        nbconvert installed through it or by this check (a copy on PATH that
        does not verify is replaced by that install); or a jupyter-nbconvert
        verified against this converter's requirement, run by that path. The choice is
        recorded in ``_nbconvert_route``, and a conversion launches only that one.
        A jupyter-nbconvert found on PATH and not verified makes nothing ready, and
        ``dependency_unavailable_reason`` says why the converter is missing.

        Under a sandbox (``sandbox.mode`` other than ``off``) nothing is installed,
        as for the scanners, every check runs sandboxed (``_probe_scope``), and the
        route is the verified direct copy: ``uv tool run`` writes uv's tools
        directory, which the sandbox mounts read-only.

        Returns:
            True if converter is ready to use, False otherwise
        """
        with self._probe_scope():
            return self._validate_dependencies()

    def _validate_dependencies(self) -> bool:
        """``validate_plugin_dependencies`` without the scope it runs in."""
        self.dependency_unavailable_reason = None
        self._nbconvert_route = None
        self._nbconvert_path = None
        # Nothing to convert, so nbconvert is neither looked for nor installed. An
        # answer of None (the scan set could not be read) is not "no notebooks".
        # Read as far as the first candidate: the check needs no count, and the
        # count parses every notebook in the tree (candidate_input_count).
        if self._has_candidate_input() is False:
            return True
        # nbconvert is needed, so its version is worth asking for: `uv tool run
        # --from nbconvert`, which resolves and downloads nbconvert to answer.
        self.resolve_deferred_tool_version()

        if self.use_uv_tool and not sandbox_requested(self.context):
            # Check if tool is already available (UV-installed or pre-installed)
            installation_info = self._get_tool_installation_info()

            if installation_info.get("available"):
                source = installation_info.get("preferred_source", "unknown")
                # uv has nbconvert installed, and its version under the
                # converter's requirement (the runner probes with the one --from
                # spec the run uses) could be read: that environment resolves,
                # so the run through it will. An installed copy whose version
                # under the requirement could not be read is not taken as ready
                # on the install alone: offline, uv then failed every notebook at
                # conversion where the check could have said the converter is
                # unavailable; it is verified another way below, as a copy from
                # PATH is. Only a report that carries the version field and
                # answers None says the probe failed: a report with no such
                # field (a caller that answers the source alone) made no probe,
                # and the install stands on its own as it did before the probe
                # was read here.
                version_unreadable = (
                    "uv_version" in installation_info
                    and not installation_info["uv_version"]
                )
                if source == "uv" and not version_unreadable:
                    ASH_LOGGER.debug(f"{self.command} already installed via UV tool")
                    self._nbconvert_route = "uv"
                    return True
                if source == "uv":
                    ASH_LOGGER.debug(
                        f"{self.command} is installed through uv, but its version "
                        "under the converter's requirement could not be read; "
                        "verifying nbconvert another way"
                    )
                # A copy on PATH runs only once resolved by the scan's own
                # lookup and verified, and then by that path: the installation
                # info's find is not a way around the lookup's refusals.
                found = self._verified_direct_nbconvert()
                if found.path is not None:
                    ASH_LOGGER.debug(
                        f"Using pre-installed {self.command} at {found.path} "
                        "directly; it satisfies the converter's requirement",
                        extra=NO_MARKUP,
                    )
                    self._use_direct_nbconvert(found)
                    return True
                # uv being present is not by itself a way to run nbconvert:
                # nbconvert is installed through uv, with the converter's
                # requirement, and the uv route is chosen only when that
                # succeeds. With the install failing (offline, say), the
                # converter is missing, with the verification's reason, rather
                # than ready with every notebook failing at conversion.
                if self._install_uv_tool(timeout=self.config.options.install_timeout):
                    # The refused copy is detail here, logged once with its
                    # host path (found.detail): the scan still converts,
                    # through uv.
                    ASH_LOGGER.debug(
                        shown_on_one_line(
                            f"{self.command} on PATH is not used ({found.detail}); "
                            "nbconvert was installed through uv and runs through it"
                        ),
                        extra=NO_MARKUP,
                    )
                    self.tool_version = self._get_uv_tool_version(_tool_name(self))
                    self._nbconvert_route = "uv"
                    return True
                return self._nbconvert_unavailable(found.reason, found.detail)

            # Tool not available, attempt installation
            installation_success = self._install_uv_tool(
                timeout=self.config.options.install_timeout
            )

            if installation_success:
                ASH_LOGGER.debug(f"UV tool installation successful for {self.command}")
                # Update tool version after successful installation
                self.tool_version = self._get_uv_tool_version(_tool_name(self))
                self._nbconvert_route = "uv"
                return True
            else:
                ASH_LOGGER.warning(
                    f"UV tool installation failed for {self.command}, looking for "
                    f"a {self.command} that satisfies the converter's requirement"
                )
        elif self.use_uv_tool:
            # A sandboxed scan runs nbconvert directly: `uv tool run` writes uv's
            # tools directory, which the sandbox mounts read-only (measured with
            # uv 0.12: "Could not create temporary file"), and installing runs
            # the package's build code outside any sandbox, so a sandboxed scan
            # installs no tool. Run `ash dependencies install` first for a copy
            # the lookup below can verify.
            ASH_LOGGER.debug(
                "A sandboxed scan does not run nbconvert through uv; looking for "
                f"a {self.command} that satisfies the converter's requirement"
            )

        # An installed jupyter-nbconvert, run directly by its absolute path, and
        # only once its nbconvert is verified to satisfy tool_version. Nothing is
        # run to find it: a copy that answers a probe by name says nothing about
        # which nbconvert it belongs to.
        found = self._verified_direct_nbconvert()
        if found.path is not None:
            ASH_LOGGER.debug(f"Found {self.command} at {found.path}", extra=NO_MARKUP)
            self._use_direct_nbconvert(found)
            return True
        return self._nbconvert_unavailable(found.reason, found.detail)

    def _use_direct_nbconvert(self, found: _FoundNbconvert) -> None:
        """Record the verified copy as the one a conversion runs, and its own
        version as the reported ``tool_version``: on this route the version
        that runs is the copy's, not the one uv resolves under the
        requirement."""
        self._nbconvert_route = "direct"
        self._nbconvert_path = found.path
        # The copy's own version, or none at all: a copy whose --version
        # answered nothing leaves the version unknown, where keeping the
        # deferred probe's answer would report the version uv resolved,
        # which is not what runs on this route.
        self.tool_version = found.version or None

    def _nbconvert_unavailable(
        self, reason: Optional[str], detail: Optional[str] = None
    ) -> bool:
        """The dependency check's answer when nothing can run nbconvert: False,
        with ``reason`` recorded as ``dependency_unavailable_reason``. The one
        warning carries ``detail`` where there is one: the refused copy's host
        path belongs in the log, never in the recorded reason."""
        self.dependency_unavailable_reason = reason
        ASH_LOGGER.warning(
            shown_on_one_line(
                f"Converter {self.command} is not available: {detail or reason}. "
                f"Jupyter notebook conversion will be skipped."
            ),
            extra=NO_MARKUP,
        )
        return False

    def _verified_direct_nbconvert(
        self, executable: Optional[str] = None
    ) -> _FoundNbconvert:
        """The ``jupyter-nbconvert`` to run directly, as a :class:`_FoundNbconvert`.

        With no ``executable``, the one :func:`lookup_for_scan` finds, so its
        refusals hold for every caller. With one, that copy: the conversion
        passes the path the dependency check recorded, so a PATH that changed
        since the check cannot swap in a copy the check never saw. Either way it
        counts only once :func:`verify_pre_installed_tool` says its nbconvert
        satisfies the converter's requirement (``tool_version`` and extras), as
        a scanner's tool from PATH is checked. The verdict is remembered per
        file, so asking again at conversion costs nothing. A verified copy's
        ``version`` is the verdict's, read from the copy itself, so the caller
        reports the version that runs. The reason is what the dependency check
        records as ``dependency_unavailable_reason``, so it names no host path;
        the results' row for the converter carries it as its own
        ``dependency_unavailable_reason``, beside the dependencies recorded as
        unavailable and the candidate count, and a conversion
        that refuses the copy records its own fixed reason for the input. The
        detail names the copy by its path, and the caller logs it at the level
        of what the refusal means there (the dependency check may still install
        through uv).
        """
        from automated_security_helper.utils.pre_installed_tool import (
            verify_pre_installed_tool,
        )
        from automated_security_helper.utils.uv_tool_runner import find_uv_or_none

        extras = self._get_tool_package_extras()
        constraint = self._get_tool_version_constraint()
        # Only messages below name the requirement, so it is the shown form;
        # the verification gets the constraint itself.
        requirement = self._shown_uv_from_spec()
        if executable is None:
            executable, refused = lookup_for_scan(
                _tool_name(self), self.context.source_dir
            )
            if executable is None:
                reason = refused or (
                    f"no {self.command} was found to run {requirement!r} with"
                )
                return _FoundNbconvert(None, reason, reason, None)
        verdict = verify_pre_installed_tool(
            executable,
            self._uv_package(),
            extras,
            constraint,
            uv_executable=find_uv_or_none(),
            values=self._values_to_redact(),
        )
        if verdict.status == ToolInstallStatus.SATISFIED:
            return _FoundNbconvert(
                executable, None, None, getattr(verdict, "version", None)
            )
        # The recorded reason takes the verdict's summary, never its detail:
        # the detail names the copy by path and can quote the probe's own
        # output or the real constraint, and the reason reaches the results.
        summary = verdict.summary
        return _FoundNbconvert(
            None,
            (
                f"the {self.command} found cannot be used, as its nbconvert "
                f"does not satisfy {requirement!r}"
                + (f": {summary}" if summary else "")
            ),
            (
                f"the {self.command} at {executable} cannot be used, as its "
                f"nbconvert does not satisfy {requirement!r}: {verdict.detail}"
            ),
            getattr(verdict, "version", None),
        )

    def _report_invalid_notebook(
        self,
        ipynb_file: str,
        notebook: Optional[Dict[str, Any]],
        report: _InvalidReport,
        converted_text: str,
    ) -> None:
        """Say so when nbconvert exited 0 and wrote a converted file for a notebook
        nbformat reports invalid.

        nbconvert keeps what it can read of such a notebook and leaves out the rest,
        so the run reads as a success while a cell's code may be missing from the
        converted file. The converted file says which: every cell that may hold code
        is looked for in ``converted_text``, whether or not the report names it,
        because nbformat reports only the first error it finds
        (``_cells_missing_from``). A cell whose source is not in the file is code
        that reached no scanner, whatever nbformat said about it. The notebook is
        then recorded as a failed input of kind input, as an archive extracted only
        in part is, so the completeness gate counts it once and a reviewed
        suppression can accept it; the converted file stays and is scanned. A place
        the report names that is no cell of the notebook is recorded the same way.
        When every such cell is in the file, the report is a warning: nbformat checks
        more than nbconvert needs, an extra key or a count out of range say, and
        nbconvert renders such a cell whole.

        Only the places are read from the report, and only they are said: it
        quotes the offending value. nbformat reports the first error it finds, so
        a place named is the first, not every one.
        """
        shown = relative_display(ipynb_file, self.context.source_dir)
        cells, upgraded = _cells_as_nbformat_counts(notebook or {})
        counted = _UPGRADED_COUNT if upgraded else ""
        left_out = sorted(
            {
                *_cells_missing_from(converted_text, cells, upgraded),
                *(index for index in report.cells if index >= len(cells)),
            }
        )
        if left_out:
            self.record_failed_input(
                ipynb_file,
                "it was converted only in part: nbformat reports it invalid and the "
                f"converted file does not hold the source of {_cell_places(left_out)}"
                f", so {'its' if len(left_out) == 1 else 'their'} code may be "
                f"missing from it{counted}",
                kind=FailureKind.INPUT,
            )
            return
        every = "every cell that may hold code is in the converted file"
        if report.cells:
            text = (
                f"nbconvert converted '{shown}', although nbformat reports it "
                f"invalid, first at {_cell_places(report.cells)}; {every}{counted}"
            )
        elif report.elsewhere:
            text = (
                f"nbconvert converted '{shown}', although nbformat reports it "
                f"invalid at a place outside its cells, so no cell is named; {every}"
            )
        else:
            text = (
                f"nbconvert converted '{shown}' although nbformat reports it invalid "
                f"at a place it did not name; {every}"
            )
        ASH_LOGGER.warning(shown_on_one_line(text), extra=NO_MARKUP)

    def _execute_nbconvert_via_uv(
        self,
        cmd: List[str],
        timeout: int = 60,
        cwd: Optional[Path] = None,
    ) -> bool:
        """Execute jupyter nbconvert command via UV tool runner.

        Args:
            cmd: Command list to execute (should start with 'jupyter')
            timeout: Timeout in seconds
            cwd: Working directory for nbconvert. It must not be the scanned tree:
                nbconvert puts its working directory first on ``sys.path`` and reads
                ``jupyter_nbconvert_config`` files from it, and
                ``TemplateExporter.extra_template_basedirs`` defaults to it, so a
                ``python/`` or ``script/`` directory there replaces the template
                nbconvert renders the output with. With no value, an empty
                temporary directory is used.

        Returns:
            True if nbconvert succeeded, False if uv could not run it at all: uv is
            unavailable, the run did not start, uv failed itself (its own
            ``error:`` line), or the runner raised. No other nbconvert runs in
            uv's place. On success, where nbformat's report placed the error, if it
            reported one, is left in ``_nbformat_report`` for the caller.

        Raises:
            subprocess.CalledProcessError: nbconvert ran under uv and exited
                non-zero, as the direct route raises it.
            subprocess.TimeoutExpired: nbconvert ran under uv and did not finish.
        """
        if cwd is None:
            with tempfile.TemporaryDirectory(prefix="ash-nbconvert-cwd-") as empty:
                return self._execute_nbconvert_via_uv(
                    cmd, timeout=timeout, cwd=Path(empty)
                )
        try:
            from automated_security_helper.utils.uv_tool_runner import (
                get_uv_tool_runner,
                UVToolRunnerError,
            )

            uv_runner = get_uv_tool_runner()

            # Check UV availability
            if not uv_runner.is_uv_available():
                ASH_LOGGER.debug(
                    f"{uv_runner.unavailable_reason()} for nbconvert execution"
                )
                return False

            # Extract jupyter arguments (skip 'jupyter')
            if len(cmd) < 1 or cmd[0] != "jupyter":
                ASH_LOGGER.error(f"Invalid jupyter command format: {cmd}")
                return False

            jupyter_args = cmd[2:]  # Skip 'jupyter' and 'nbconvert'

            ASH_LOGGER.debug(f"Executing jupyter via UV with args: {jupyter_args}")

            # The requirement goes in the one --from spec, nbconvert plus tool_version,
            # as the scanners pass theirs, so uv runs a version that satisfies it or
            # none. run_tool's version_constraint would build a second --from from
            # the command name, which uv refuses.
            requirement = self._uv_from_spec()
            result = uv_runner.run_tool(
                tool_name=_tool_name(self),
                package_name=requirement,
                args=jupyter_args,
                cwd=cwd,
                capture_output=True,
                text=True,
                check=False,
                package_extras=None,
                version_constraint=None,
                timeout=timeout,
                # uv's own resolver and installer lines land on stderr ahead of
                # any diagnostic, and _is_uv_error judges the first line, so
                # without --quiet a uv failure behind an "Installed 1 package"
                # line reads as nbconvert's.
                quiet=True,
            )

            from automated_security_helper.utils.subprocess_utils import (
                PostRunErrorProcess,
                SpawnFailedProcess,
                TimedOutProcess,
            )

            # On this route (run_tool without results_dir) a cancelled scan
            # raises ScanCancelled out of the runner. A cancel that comes back
            # as a response instead is re-raised as the same stop: read as a
            # run result it would be recorded per notebook, and the loop would
            # go on converting under a scan that is stopping.
            if getattr(result, "cancelled", False):
                raise ScanCancelled(
                    getattr(result, "error", "") or "the scan was cancelled"
                )

            # Flags first: a run whose output ASH could not record can exit 0,
            # and it converted nothing ASH can rely on.
            if run_succeeded(result):
                ASH_LOGGER.debug("jupyter execution via UV succeeded")
                self._nbformat_report = _invalid_report(getattr(result, "stderr", None))
                return True
            if isinstance(result, PostRunErrorProcess):
                # ASH's failure after the start, whatever the code: no verdict
                # of nbconvert's on the notebook. A tool ASH stopped while it
                # ran has no code at all, and "exit code None" would read as
                # one. A negative code is a signal's, not an exit code. The
                # attribution ("a signal ASH did not send") is the runner's
                # call, carried as ``signaled``: the builders withhold it when
                # ASH's own stop may have been the sender (a kill while the
                # server stops, after a failed wait), and re-deriving it here
                # from the bare code claimed an outside sender for those.
                # Without the flag the death is named, not attributed.
                if getattr(result, "signaled", False):
                    death = signal_death(result.returncode, "jupyter execution via UV")
                else:
                    death = signal_ending(result.returncode, "jupyter execution via UV")
                if death is not None:
                    _, reason = death
                    ASH_LOGGER.warning(
                        reason + (f": {result.error}" if result.error else ""),
                        extra=NO_MARKUP,
                    )
                    return False
                code_text = (
                    "with no exit code observed"
                    if result.returncode is None
                    else f"with exit code {result.returncode}"
                )
                ASH_LOGGER.warning(
                    f"jupyter execution via UV failed {code_text}"
                    + (f": {result.error}" if result.error else ""),
                    extra=NO_MARKUP,
                )
                return False
            # uv's own diagnostics quote the --from requirement as resolved,
            # which the converter otherwise shows only as _shown_uv_from_spec
            # shows it: a constraint the config read from the environment is a
            # value, and ash.log is a sink, so the stderr is redacted with the
            # plugin's values before it is logged, as the mixin's lines are.
            if isinstance(result, SpawnFailedProcess):
                ASH_LOGGER.warning(
                    "uv could not be started: "
                    f"{text_without_values(str(result.stderr), self._values_to_redact())}",
                    extra=NO_MARKUP,
                )
                return False
            if _is_uv_error(result.stderr):
                # uv's own failure, such as an environment it could not provide
                # offline, or no nbconvert that satisfies the requirement:
                # nbconvert never ran.
                ASH_LOGGER.warning(
                    "uv could not run nbconvert: "
                    + text_without_values(
                        ANSI_ESCAPE.sub("", str(result.stderr)).strip(),
                        self._values_to_redact(),
                    ),
                    extra=NO_MARKUP,
                )
                return False
            if isinstance(result, TimedOutProcess):
                # With whether ASH's stop ended nbconvert: a run the stop did not
                # end has no exit code and may still be running, and a plain
                # TimeoutExpired dropped that fact on the way to the record.
                raise _NbconvertTimedOut(
                    result.args,
                    timeout,
                    result.stdout,
                    result.stderr,
                    could_not_stop=bool(getattr(result, "could_not_stop", False)),
                    could_not_stop_pid=getattr(result, "could_not_stop_pid", None),
                )
            raise subprocess.CalledProcessError(
                result.returncode, result.args, result.stdout, result.stderr
            )

        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            # nbconvert's own verdict on the notebook: not uv failing to run it.
            raise
        except ImportError as e:
            # Before the runner-error clause: that clause names UVToolRunnerError,
            # which the import above binds, so when the import itself failed,
            # reaching the clause raised UnboundLocalError in place of this.
            ASH_LOGGER.warning(f"UV tool runner module not available: {e}")
            return False
        except UVToolRunnerError as e:
            ASH_LOGGER.warning(f"UV tool runner error for jupyter: {e}")
            return False
        except Exception as e:
            ASH_LOGGER.warning(f"Unexpected error during UV jupyter execution: {e}")
            return False

    def _notebooks_in_scan_set(self) -> List[str]:
        """Every notebook in the scan set, found without invoking nbconvert.

        A name ending in ``.ipynb`` in any case counts, as the archive converter reads
        a member's suffix, so a capital suffix does not hide a notebook.

        Extracted from ``convert`` so ``candidate_input_count`` can answer from the same
        predicate rather than a second copy of it. A second copy is the specific thing to
        avoid here: the count decides whether a missing nbconvert costs coverage, so a
        copy that drifted from the real selection would make the completeness gate fire
        on files this converter would not have touched, or stay silent on ones it would.

        Paths as the scan set gives them: stripping them would turn a file whose
        name ends in whitespace into one that does not exist, and such a name is
        not a notebook's, since its suffix is not ``.ipynb``.

        The workspace's output directory goes with the scan's own: when this
        run's recorded list cannot be read back, the walk here leaves it out as
        the orchestrator's did, instead of converting notebooks from another
        project's output.
        """
        workspace_output_dir = getattr(self.context, "workspace_output_dir", None)
        ipynb_files = scan_set(
            source=self.context.source_dir,
            output=self.context.output_dir,
            honor_ignore_files=honors_ignore_files(self.context.config),
            run_id=getattr(self.context, "run_id", None),
            workspace_output_dir=(
                None if workspace_output_dir is None else str(workspace_output_dir)
            ),
        )
        return [f for f in ipynb_files if f.lower().endswith(".ipynb")]

    def _would_hand_to_nbconvert(self, ipynb_file: str) -> bool:
        """Whether convert() would launch nbconvert on this notebook: its content,
        within _NOTEBOOK_MAX_BYTES, is a notebook by _parse_notebook's reading.

        A file convert() records as an input error before any launch (not JSON,
        a Git LFS pointer, a fixture stub named .ipynb) is no candidate: counted,
        it made the completeness gate fail an unavailable nbconvert over a file an
        available one would never have been handed, while a reviewed suppression
        accepts the input either way. A file that cannot be read counts, since
        nothing says it is not a notebook.
        """
        try:
            with self.open_source_file(ipynb_file) as handle:
                content = handle.read(_NOTEBOOK_MAX_BYTES + 1)
        except Exception:
            return True
        if len(content) > _NOTEBOOK_MAX_BYTES:
            return False
        return _parse_notebook(content)[1] is None

    def _ignore_paths_skipping_conversion(self) -> List[IgnorePathWithReason]:
        """The ignore paths that keep a notebook from being converted.

        An expired entry no longer applies (active_ignore_paths); of the rest,
        only the entries the operator supplied skip conversion, and
        --ignore-suppressions lifts them all (ignore_paths_that_skip_scanning).
        One reading for convert() and candidate_input_count, so the count says
        what the conversion would have done.
        """
        return ignore_paths_that_skip_scanning(
            active_ignore_paths(self.context.config.global_settings.ignore_paths),
            ignore_suppressions=self.context.ignore_suppressions,
        )

    def _ignored_by(
        self, ipynb_file: str, ignore_paths: List[IgnorePathWithReason]
    ) -> Optional[IgnorePathWithReason]:
        """The first of ``ignore_paths`` naming the notebook, or None.

        None, without reading the path, when there are no ignore paths; and None
        for a scan-set path that is not lexically under the source directory (one
        reached through a link, or spelled another way), since an ignore path is
        written relative to the tree and names no such path. Raising there made a
        notebook's conversion a gating tool failure where nothing was wrong with
        the notebook.
        """
        if not ignore_paths:
            return None
        try:
            rel_path = Path(ipynb_file).relative_to(self.context.source_dir).as_posix()
        except ValueError:
            return None
        for ignore_path in ignore_paths:
            if ignore_path_matches(rel_path, ignore_path.path):
                return ignore_path
        return None

    def _candidate_notebooks(self) -> Iterator[str]:
        """The notebooks convert() would hand to nbconvert, one at a time.

        Less the notebooks convert() would refuse, judged by the same check it
        opens them with, so a symlinked notebook is not counted as lost coverage,
        less those it would skip for an ignore path, read as convert() reads them,
        so a tree whose only notebooks are ignored does not fail the gate over
        files the converter would not have touched, and less those it would record
        as input errors before any launch (_would_hand_to_nbconvert), for the same
        reason. A generator: the last check reads and parses each notebook (up to
        _NOTEBOOK_MAX_BYTES), so a caller that only asks whether there is one stops
        at the first (_has_candidate_input) instead of parsing the whole tree.
        """
        ignore_paths = self._ignore_paths_skipping_conversion()
        for notebook in self._notebooks_in_scan_set():
            if (
                refusal_reason(notebook, self.context.source_dir) is None
                and self._ignored_by(notebook, ignore_paths) is None
                and self._would_hand_to_nbconvert(notebook)
            ):
                yield notebook

    def _has_candidate_input(self) -> bool | None:
        """Whether this converter would convert any notebook: ``candidate_input_count``
        read only as far as its first candidate.

        The dependency check asks only whether nbconvert is needed at all, and the
        count parsed every notebook in the tree (hundreds of megabytes each, on a
        tree of notebooks with embedded outputs) to answer a yes-or-no question;
        convert() then parses them again. None when the scan set cannot be read,
        as the count answers None: that is not evidence of no notebooks.
        """
        try:
            return any(True for _notebook in self._candidate_notebooks())
        except Exception as exc:  # pragma: no cover - defensive
            ASH_LOGGER.debug(
                f"Could not look for a .ipynb candidate for the jupyter converter "
                f"({exc!r}); reporting no answer so the completeness gate stays strict"
            )
            return None

    def candidate_input_count(self) -> int | None:
        """How many notebooks this converter would convert, tool or no tool.

        ``scan_set`` reads the filesystem and the ignore rules; nbconvert is not involved,
        which is what lets this be answered for a converter that has already been dropped
        for an unavailable tool. That is the case it exists for: in ``--mode nix`` the dev
        shell supplies scanner binaries and exports ``ASH_OFFLINE=YES``, so
        ``uv tool install nbconvert`` is correctly refused and this converter is
        unavailable on every such run. Before this method the completeness gate reported
        that as lost conversion coverage even on a tree with no notebooks in it, which is
        what failed both nix CI legs on a fixture holding one YAML template, one Python
        file and one package.json.

        Returning a real count rather than None on the error path is deliberate: if the
        scan set cannot be read, that is not evidence of zero notebooks, so it answers
        None and the gate stays strict.
        """
        try:
            return sum(1 for _notebook in self._candidate_notebooks())
        except Exception as exc:  # pragma: no cover - defensive
            ASH_LOGGER.debug(
                f"Could not count .ipynb candidates for the jupyter converter ({exc!r}); "
                "reporting no count so the completeness gate stays strict"
            )
            return None

    @staticmethod
    def _stage_notebook(
        content: bytes,
        staged: Path,
        notebook: Optional[Dict[str, Any]] = None,
        display: Optional[str] = None,
    ) -> str:
        """Write the notebook nbconvert will read, and choose its exporter.

        The exporter is ASH's choice, by the notebook's language
        (_notebook_language: ``language_info.name``, else ``kernelspec.language``):
        ``python`` for a Python notebook (``python``, ``python3`` and the like) or
        one that names no language, and nbconvert's generic ``script`` otherwise.
        Two ``language_info`` keys are removed from the copy, because the notebook
        is tree content: ``nbconvert_exporter``, since nbconvert imports whatever
        class it names, and ``file_extension`` unless it is a plain extension,
        since the script exporter appends it to the output name; a ``null`` there,
        which the exporter cannot append, goes too. Content that is not a JSON
        object is copied unchanged and left for nbconvert to reject.

        ``notebook`` is ``content``'s parsed object, from the caller's pre-check, so
        the file is read once; with None the content is parsed here. The copy
        written is the content, re-encoded only when a key is removed.

        Returns:
            The ``--to`` value to run nbconvert with.
        """
        exporter = "python"
        if notebook is None:
            try:
                notebook = json.loads(content)
            except ValueError:
                notebook = None
        if isinstance(notebook, dict):
            language = _notebook_language(notebook)
            if language is not None and not _PYTHON_LANGUAGE.fullmatch(language):
                exporter = "script"
            metadata = notebook.get("metadata")
            language_info = (
                metadata.get("language_info") if isinstance(metadata, dict) else None
            )
            if isinstance(language_info, dict):
                removed = "nbconvert_exporter" in language_info
                language_info.pop("nbconvert_exporter", None)
                if "file_extension" in language_info:
                    extension = language_info["file_extension"]
                    if not (
                        isinstance(extension, str)
                        and _PLAIN_EXTENSION.fullmatch(extension)
                    ):
                        del language_info["file_extension"]
                        removed = True
                        if display is not None:
                            ASH_LOGGER.warning(
                                shown_on_one_line(
                                    f"Converting '{display}': "
                                    "/metadata/language_info/file_extension is not "
                                    "a plain extension, so the copy nbconvert reads "
                                    "leaves it out and the converted file takes "
                                    "nbconvert's default extension"
                                ),
                                extra=NO_MARKUP,
                            )
                if removed:
                    content = json.dumps(notebook).encode("utf-8")
        staged.write_bytes(content)
        return exporter

    def _run_nbconvert(
        self,
        notebook: Path,
        output_dir: Path,
        display: str,
        exporter: str = "python",
    ) -> Optional[_InvalidReport]:
        """Run nbconvert on ``notebook``, writing its output into ``output_dir``.

        nbconvert runs in the staged notebook's directory, which holds nothing but the
        copy. It must not run in the scanned tree: ``NbConvertApp.init_syspath`` puts
        the working directory first on ``sys.path``, it reads
        ``jupyter_nbconvert_config`` files from it, and
        ``TemplateExporter.extra_template_basedirs`` defaults to it, so a module or a
        template directory there would be used.

        nbconvert is launched once, the way the dependency check chose
        (``_nbconvert_route``): through uv, or the jupyter-nbconvert it verified, by
        that path. A sandboxed scan launches the verified copy through the
        scanner-sandbox choke point (``spawn_run``) instead of uv: ``uv tool run``
        writes uv's tools directory, which the sandbox mounts read-only.

        Args:
            notebook: The staged copy to convert.
            output_dir: An empty directory for nbconvert to write into. The output is
                named after the copy, ``notebook`` plus the exporter's extension.
            display: The original notebook's path, for messages.
            exporter: The ``--to`` exporter, as :meth:`_stage_notebook` chose it.

        Returns:
            Where nbformat's report in nbconvert's stderr placed the error, when
            nbconvert exited 0 and reported the notebook invalid; None when it
            reported nothing. The caller says so once it knows nbconvert wrote an
            output (:meth:`_report_invalid_notebook`).

        Raises:
            subprocess.CalledProcessError: nbconvert exited non-zero, on either
                route.
            subprocess.TimeoutExpired: nbconvert did not finish in time, on either
                route.
            SandboxUnavailable: the sandbox backend refused this one spawn.
            _NbconvertNotRun: uv could not run nbconvert on the notebook, the
                jupyter-nbconvert the check chose cannot be used now, the OS
                refused the direct launch, or an OSError ended its run after the
                start. Its message names no path: the failed
                input's record names the notebook, and the copy's path is the
                host's, so it is logged and not recorded.
        """
        run_dir = notebook.parent
        cmd = [
            "jupyter",
            "nbconvert",
            "--log-level",
            "WARN",
            "--to",
            exporter,
            # nbconvert expands each notebook argument with glob.glob. The name is
            # fixed, but the staging directory's path comes from TMPDIR.
            glob.escape(str(notebook)),
            "--output",
            notebook.stem,
            "--output-dir",
            str(output_dir),
        ]

        sandboxed = sandbox_requested(self.context)
        self._nbformat_report = None
        if not sandboxed and self.use_uv_tool and self._nbconvert_route in (None, "uv"):
            if self._execute_nbconvert_via_uv(cmd, timeout=60, cwd=run_dir):
                return self._nbformat_report
            # uv was the check's choice, so no jupyter-nbconvert from PATH runs in
            # its place: a second run after nbconvert failed on the notebook would
            # double the time and report the second failure's reason.
            # No path in the reason: the failed input's record names the notebook.
            raise _NbconvertNotRun(
                f"uv could not run nbconvert, and no other {self.command} is run "
                "in its place"
            )
        # The copy the dependency check verified, by the path it recorded,
        # verified again; one that does not satisfy tool_version now is not
        # run, and the notebook is not converted.
        found = self._verified_direct_nbconvert(
            executable=getattr(self, "_nbconvert_path", None)
        )
        if found.path is None:
            # The detail names the copy by its host path and quotes its
            # verdict: logged once, on one line, and the record keeps a reason
            # with neither.
            ASH_LOGGER.warning(
                shown_on_one_line(
                    f"nbconvert is not run for {display}: {found.detail}"
                ),
                extra=NO_MARKUP,
            )
            raise _NbconvertNotRun(
                f"the {self.command} the dependency check chose cannot be used now, "
                f"and no other {self.command} is run in its place"
            )
        direct = [found.path, *cmd[2:]]
        try:
            if sandboxed:
                # Under a sandbox the launch goes through the scanner-sandbox
                # choke point, which confines it to the conversion scope
                # (_conversion_scope), records it, and stops it with a
                # cancelled scan, as run_ended_with_the_server does for an
                # unsandboxed helper.
                result = spawn_run(  # nosec B603 — list args, the verified nbconvert's absolute path
                    direct,
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    timeout=60,
                    cwd=run_dir,
                    env=child_environ(),
                )
            else:
                # In a process group the MCP server kills when it stops: through
                # plain subprocess.run nbconvert outlived it, for up to its 60 s.
                result = run_ended_with_the_server(  # nosec B603 — list args, the verified nbconvert's absolute path
                    direct,
                    capture_output=True,
                    # Not ASH's stdin: a terminal, a CI pipe or the MCP client's
                    # channel.
                    stdin=subprocess.DEVNULL,
                    text=True,
                    timeout=60,
                    cwd=run_dir,
                    env=snapshot_environ(),
                )
        except SandboxUnavailable:
            # The backend refused this one spawn: recorded as a refused input by
            # the caller, not as a run of nbconvert.
            raise
        except OSError as e:
            # The launch itself failed (the verified copy gone, or not
            # executable): nbconvert never ran, and the OS's own reason says
            # why, with no path and no file content. Raised here, around the
            # one launch, so an OSError in ASH's own work before or after it
            # keeps its own record. The launch and the run share this one
            # clause, so the call's record of its start tells them apart
            # first: an error raised after the process existed is a failed
            # run, whatever its errno (a read of nbconvert's output can give
            # EAGAIN or ENOMEM too), and "could not be started" misnamed it.
            # Only a call that records its start carries the record
            # (spawn_run does); an error with none is read by its code: an
            # error the OS gives a launch (_LAUNCH_ERRNOS) says nbconvert was
            # not started, and any other (an I/O error reading its output,
            # say) that its run failed.
            what = e.strerror or type(e).__name__
            if spawn_run_failure_after_the_start(direct, e) is not None:
                raise _NbconvertNotRun(f"the run of nbconvert failed: {what}")
            if isinstance(e, (FileNotFoundError, PermissionError, NotADirectoryError)):
                raise _NbconvertNotRun(f"nbconvert could not be started: {what}")
            if e.errno in _LAUNCH_ERRNOS:
                raise _NbconvertNotRun(f"nbconvert could not be started: {what}")
            raise _NbconvertNotRun(f"the run of nbconvert failed: {what}")
        if result.returncode != 0:
            raise subprocess.CalledProcessError(
                result.returncode, direct, result.stdout, result.stderr
            )
        return _invalid_report(getattr(result, "stderr", None))

    def _output_base(self, ipynb_file: str, taken: Dict[str, str]) -> Path:
        """``<results_dir>/<name>-converted``, where this notebook's output goes.

        The name is the notebook's path relative to the scanned tree, folded into
        one component (get_normalized_filename). It was the path relative to the
        process working directory, so a run from outside the tree wrote the
        host's absolute path into the name and two runs named one notebook two
        ways. Two things change it, each written to the log with the notebook it
        stands for. A folded name another
        notebook of this run already took (``a b.ipynb`` and ``a-b.ipynb`` fold
        to one name) gets a digest of this notebook's path relative to the
        scanned tree, so neither output overwrites the other: before this the
        later conversion removed the earlier notebook's output, and that
        notebook was never scanned. A folded name longer than a file name may be
        is cut to _OUTPUT_NAME_MAX_BYTES and given the digest, so a long or
        non-ASCII notebook path does not fail its own conversion. ``taken`` maps
        each name used so far to its notebook.
        """
        relative = relative_display(ipynb_file, self.context.source_dir)
        folded = get_normalized_filename(relative)
        digest = hashlib.sha256(
            relative.encode("utf-8", "surrogateescape")
        ).hexdigest()[:_OUTPUT_DIGEST_CHARS]
        name = folded
        reason = None
        # Encoded with surrogateescape, as the digest is: a name that holds a byte
        # the filesystem did not decode is folded, not failed.
        if len(name.encode("utf-8", "surrogateescape")) > _OUTPUT_NAME_MAX_BYTES:
            name = (
                name.encode("utf-8", "surrogateescape")[:_OUTPUT_NAME_MAX_BYTES]
                .decode("utf-8", "ignore")
                .rstrip("-_")
            )
            reason = "its folded name is longer than a file name may be"
        # ``taken`` is keyed case-folded: the results directory may sit on a
        # case-insensitive filesystem (APFS, NTFS), where two names that differ
        # only in case are one file.
        if name.casefold() in taken:
            reason = f"its folded name is also that of {taken[name.casefold()]}"
        if reason is not None:
            name = f"{name}-{digest}"
            while name.casefold() in taken:
                name = f"{name}-{digest}"
            ASH_LOGGER.info(
                shown_on_one_line(
                    f"Converting {relative} to {name}-converted: {reason}"
                ),
                extra=NO_MARKUP,
            )
        taken[name.casefold()] = relative
        return self.results_dir.joinpath(f"{name}-converted")

    @staticmethod
    def _move_output(output_dir: Path, target_base: Path) -> Optional[Path]:
        """Move nbconvert's output to ``target_base`` plus its extension.

        nbconvert names its output after the staged copy: ``notebook.py`` from the
        python exporter, and from the script exporter ``notebook`` plus the
        notebook's ``file_extension`` (``.r`` for R). The extension is kept, so the
        converted file of an R notebook is ``<name>-converted.r``, as it was when
        nbconvert wrote it there itself.

        Returns:
            The converted file, or None when nbconvert did not write exactly one.
        """
        written = [
            entry
            for entry in output_dir.iterdir()
            if (entry.name == _STAGED_NAME or entry.name.startswith(f"{_STAGED_NAME}."))
            and entry.is_file()
            and not entry.is_symlink()
        ]
        if len(written) != 1:
            return None
        (produced,) = written
        target = target_base.with_name(
            target_base.name + produced.name[len(_STAGED_NAME) :]
        )
        from automated_security_helper.utils.sandbox.fs_guard import open_for_write

        target.parent.mkdir(parents=True, exist_ok=True)
        # Created fresh and never through a link: anything already at the name is
        # removed, O_EXCL refuses whatever appears in its place, and fs_guard
        # follows no link at a directory below the output directory either.
        target.unlink(missing_ok=True)
        with (
            open_for_write(target, binary=True, mode=0o644, exclusive=True) as out,
            produced.open("rb") as source,
        ):
            shutil.copyfileobj(source, out)
        return target

    def _conversion_scope(self, staging_dir: Path) -> ContextManager[None]:
        """Where one notebook's nbconvert runs: sandboxed like a scanner, or as is.

        Under a sandbox, nbconvert gets a scanner's policy: no network unless
        ``sandbox.network_scanners`` names this converter, the environment allowlist,
        the staged copy and the tool readable, and only this converter's results
        directory writable. ``staging_dir`` is the scan target, so the copy is
        readable; ``sandbox_requirements`` leaves the source and output directories
        out of the read paths.

        Raises:
            SandboxUnavailable: A sandbox was requested and cannot be provided.
        """
        if not sandbox_requested(self.context):
            return nullcontext()
        return sandbox_scope(scanner_sandbox_scope(self, self.context, staging_dir))

    def _refuse_unconfinable(self, ipynb_file: str, reason: str) -> None:
        """Record a notebook nbconvert was not run on because it could not be confined.

        The sandbox refused it: no backend could be used, or the backend could not
        plan this one spawn. Recorded once, as a failed input, which the
        completeness gate counts as lost coverage, as it counts a scanner that
        cannot be sandboxed. It was recorded as a refused input as well, and
        every report then listed the notebook twice, once as a warning-level
        refusal and once as an error-level failure, with two "scan incomplete"
        readings of one loss.
        """
        why = f"nbconvert was not run on it, the scanner sandbox refused it: {reason}"
        self.record_failed_input(ipynb_file, why)

    def _record_failure(self, ipynb_file: str, reason: str) -> None:
        """Record a notebook nbconvert ran on and did not convert.

        Recorded with or without a sandbox, and the completeness gate counts it as
        lost coverage either way: its contents reached no scanner. Under a sandbox
        the reason says so, since the confinement can be the cause.
        """
        where = " under the scanner sandbox" if sandbox_requested(self.context) else ""
        self.record_failed_input(ipynb_file, f"{reason}{where}")

    def convert(self) -> List[Path]:
        """Converts Jupyter notebooks (.ipynb files) in the source_dir to Python files using CLI.

        Returns:
            List[Path]: List of converted Python files
        """
        ASH_LOGGER.debug(
            f"Searching for .ipynb files in search_path within the ASH scan set: {self.context.source_dir}"
        )
        # Find all notebook files to scan from the scan set
        ipynb_files = self._notebooks_in_scan_set()

        ASH_LOGGER.debug(f"Found {len(ipynb_files)} .ipynb files in scan set.")
        results: List[Path] = []

        # Add warning if no Jupyter notebook files found
        if not ipynb_files:
            ASH_LOGGER.info(
                f"No Jupyter notebook (.ipynb) files found in {self.context.source_dir}"
            )
            return results

        self.results_dir.mkdir(parents=True, exist_ok=True)
        # The same reading candidate_input_count takes, so the count says what
        # this loop does.
        ignore_paths = self._ignore_paths_skipping_conversion()
        # The output names this run has used, each with its notebook, so two
        # notebooks whose paths fold to one name get two outputs (_output_base).
        taken: Dict[str, str] = {}
        # Each converted file and the notebook it came from, recorded beside the
        # output once the loop ends (record_converted_sources): a finding in the
        # converted file is placed by the notebook under --changed-files-only.
        sources: Dict[Path, str] = {}

        for ipynb_file in ipynb_files:
            try:
                skip_item = False
                # Skip directories. NO_MARKUP on every line that quotes the
                # notebook's path: the name is the tree's, and a "[/x]" in it
                # read as markup raises inside the handler, losing the line.
                if Path(ipynb_file).is_dir():
                    ASH_LOGGER.debug(
                        f"Skipping directory: {ipynb_file}", extra=NO_MARKUP
                    )
                    skip_item = True
                else:
                    ignored_by = self._ignored_by(ipynb_file, ignore_paths)
                    if ignored_by is not None:
                        ASH_LOGGER.debug(
                            f"Skipping conversion of ignored path: {ipynb_file} due to global ignore_path '{ignored_by.path}' with reason '{ignored_by.reason}'",
                            extra=NO_MARKUP,
                        )
                        skip_item = True
                if skip_item:
                    continue

                ASH_LOGGER.debug(f"Converting {ipynb_file} to .py", extra=NO_MARKUP)
                # The converted file is <name>-converted plus the exporter's extension,
                # .py for a Python notebook; see _output_base and _move_output.
                target_base = self._output_base(ipynb_file, taken)

                ASH_LOGGER.verbose(
                    f"Converting {ipynb_file} to target_path: {target_base.as_posix()}",
                    extra=NO_MARKUP,
                )

                # Opened under the scanned-tree rule. nbconvert is given a copy made
                # through this handle, never the original path, so it cannot follow a
                # link that replaced the notebook after the check.
                try:
                    notebook_handle = self.open_source_file(ipynb_file)
                except TreeInputRefused as refused:
                    self.record_refused_input(refused)
                    continue

                # The copy is staged as run/notebook.ipynb in a private directory
                # outside the tree, and nbconvert, run in run/, which holds nothing
                # but the copy, writes into a fresh directory under the converter's
                # results directory: the one place a scanner sandbox lets it write.
                self.results_dir.mkdir(parents=True, exist_ok=True)
                with (
                    notebook_handle,
                    tempfile.TemporaryDirectory(prefix="ash-nbconvert-") as staging_dir,
                    tempfile.TemporaryDirectory(
                        prefix=".ash-nbconvert-out-", dir=self.results_dir
                    ) as nbconvert_out,
                ):
                    # Read to the bound and one byte past it, so a notebook over
                    # the bound is told from one at it without reading it whole.
                    content = notebook_handle.read(_NOTEBOOK_MAX_BYTES + 1)
                    if len(content) > _NOTEBOOK_MAX_BYTES:
                        self.record_failed_input(
                            ipynb_file,
                            f"it is larger than {_NOTEBOOK_MAX_BYTES} bytes, the "
                            "most ASH reads of a notebook",
                            kind=FailureKind.INPUT,
                        )
                        continue
                    # An input error, not a tool failure: nothing nbconvert
                    # could say about the file would change what the file is,
                    # so it is never launched on one.
                    parsed, problem = _parse_notebook(content)
                    if problem is not None:
                        self.record_failed_input(
                            ipynb_file,
                            f"not a Jupyter notebook: {problem}",
                            kind=FailureKind.INPUT,
                        )
                        continue
                    confinement = self._conversion_scope(Path(staging_dir))
                    run_dir = Path(staging_dir).joinpath("run")
                    run_dir.mkdir()
                    output_dir = Path(nbconvert_out)
                    staged_notebook = run_dir.joinpath(f"{_STAGED_NAME}.ipynb")
                    exporter = self._stage_notebook(
                        content,
                        staged_notebook,
                        parsed,
                        relative_display(ipynb_file, self.context.source_dir),
                    )
                    with confinement:
                        report = self._run_nbconvert(
                            staged_notebook, output_dir, ipynb_file, exporter
                        )
                    converted = self._move_output(output_dir, target_base)

                if converted is None:
                    self._record_failure(
                        ipynb_file, "nbconvert exited 0 but wrote no output"
                    )
                    continue
                results.append(converted)
                sources[converted] = relative_display(
                    ipynb_file, self.context.source_dir
                )
                # Said only for a notebook that was converted: a run that wrote
                # nothing is recorded above, and nothing of it was converted. The
                # converted file is read back, since it says which cells nbconvert
                # left out.
                if isinstance(report, _InvalidReport):
                    self._report_invalid_notebook(
                        ipynb_file,
                        parsed,
                        report,
                        converted.read_text(encoding="utf-8", errors="replace"),
                    )
                ASH_LOGGER.debug(
                    f"Successfully converted {ipynb_file} to {converted}",
                    extra=NO_MARKUP,
                )

            # The scope could not be built, or the backend refused the spawn.
            except SandboxUnavailable as refusal:
                self._refuse_unconfinable(ipynb_file, str(refusal))
            # Every failure is recorded, not only logged: the completeness gate reads
            # failed_inputs, and a notebook that was not converted is coverage lost.
            # nbconvert is launched once, so nothing converts it in another way.
            except subprocess.TimeoutExpired as e:
                reason = f"nbconvert did not finish within {e.timeout}s"
                if getattr(e, "could_not_stop", False):
                    # The uv route's record (_NbconvertTimedOut): ASH's stop did
                    # not end nbconvert, so the notebook's reason says it may
                    # still be running, in the one wording every such report
                    # uses, with the pid where the runner knows it.
                    pid = getattr(e, "could_not_stop_pid", None)
                    referent = "nbconvert" if pid is None else f"nbconvert (pid {pid})"
                    reason = f"{reason}; {could_not_stop_sentence(referent)}"
                self._record_failure(ipynb_file, reason)
            except subprocess.CalledProcessError as e:
                # A run cancelled with the process (an MCP server stop, say)
                # reports no exit code, and "code None" would read as one. A
                # negative code is the signal that ended nbconvert, not an exit
                # code, and is worded as the uv route words it (signal_ending);
                # the direct route's runner withholds the attribution, so the
                # death is named and not attributed.
                ending = signal_ending(e.returncode, "nbconvert")
                if e.returncode is None:
                    reason = "nbconvert did not report an exit code"
                elif ending is not None:
                    reason = ending[1]
                else:
                    reason = f"nbconvert exited with code {e.returncode}"
                self._record_failure(ipynb_file, reason)
                if e.stderr:
                    ASH_LOGGER.debug(f"nbconvert stderr: {e.stderr}", extra=NO_MARKUP)
            except _NbconvertNotRun as e:
                self._record_failure(ipynb_file, str(e))
            except Exception as e:
                # The type only: the message of an error raised reading the
                # notebook can quote its content, and a failed input's reason is
                # recorded without the input's content.
                self._record_failure(
                    ipynb_file, f"conversion raised {type(e).__name__}"
                )
                import traceback

                ASH_LOGGER.debug(
                    f"Jupyter conversion error traceback: {traceback.format_exc()}"
                )

        if sources:
            record_converted_sources(self.results_dir, self.context.work_dir, sources)
        return results
