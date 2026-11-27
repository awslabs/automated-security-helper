"""Shared setup for the notebook and archive converter data-loss tests.

Nothing here starts a process, reaches the network or writes outside the
test's tmp_path. Import by dotted path:

    from tests.unit.data_loss.notebooks_archives.dl_converter_world import ...
"""

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union
from unittest.mock import Mock

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.converters.archive_converter import (
    ArchiveConverter,
    ArchiveConverterConfig,
    ArchiveConverterConfigOptions,
)
from automated_security_helper.plugin_modules.ash_builtin.converters.jupyter_converter import (
    JupyterConverter,
    JupyterConverterConfig,
)
from automated_security_helper.utils import uv_tool_runner
from automated_security_helper.utils.scan_output_dirs import (
    CONVERTED_SOURCES_FILE_NAME,
    converted_sources_of,
)
from tests.unit.converters.nbconvert_routes import (
    staged_notebook,
    use_stand_in_nbconvert,
)
from tests.unit.converters.nbconvert_stand_in import run_like_nbconvert
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, write_bytes, write_text
from tests.utils.process_guard import refuse_process_starts

JUPYTER = (
    "automated_security_helper.plugin_modules.ash_builtin.converters.jupyter_converter"
)
ARCHIVE = (
    "automated_security_helper.plugin_modules.ash_builtin.converters.archive_converter"
)


def plugin_context(tmp_path: Path, monkeypatch) -> PluginContext:
    """A context whose directories, and whose staging temp directory, live
    under *tmp_path*."""
    scratch = tmp_path / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "work",
        config=get_default_config(),
    )
    context.run_id = "d" * 32
    Path(context.source_dir).mkdir(parents=True, exist_ok=True)
    return context


def use_scan_set(monkeypatch, module: str, paths: Sequence[Path]) -> None:
    monkeypatch.setattr(
        f"{module}.scan_set", lambda **kwargs: [str(path) for path in paths]
    )


def notebook(prefix: str, codes: Sequence[str], *, language: str = "python") -> dict:
    """A notebook Jupyter has run: one code cell per entry of *codes*."""
    is_python = language == "python"
    return {
        "cells": [
            {
                "cell_type": "code",
                "execution_count": None,
                "id": f"{prefix}-{index}",
                "metadata": {},
                "outputs": [],
                "source": [code],
            }
            for index, code in enumerate(codes)
        ],
        "metadata": {
            "kernelspec": {"name": language, "language": language},
            "language_info": {
                "name": language,
                "nbconvert_exporter": "python" if is_python else "script",
                "file_extension": ".py" if is_python else ".r",
            },
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }


def code_text(nb: Mapping[str, Any]) -> str:
    """The code cells' sources joined, which is what the stand-in writes."""
    return "".join(
        "".join(cell.get("source", []))
        for cell in nb.get("cells", [])
        if cell.get("cell_type") == "code"
    )


def write_files(
    context: PluginContext, files: Mapping[str, Union[str, bytes]]
) -> List[Path]:
    """Write ``{tree-relative name: text or bytes}`` under the source tree, in
    the order given."""
    written = []
    for name, content in files.items():
        path = Path(context.source_dir) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            write_bytes(path, content)
        else:
            write_text(path, content)
        written.append(path)
    return written


def jupyter_converter(context: PluginContext) -> JupyterConverter:
    return JupyterConverter(context=context, config=JupyterConverterConfig())


class RecordingRunner:
    """A stand-in for the launch of nbconvert: records what it was given and
    answers like nbconvert would."""

    def __init__(self, answer: Callable[[list, dict], subprocess.CompletedProcess]):
        self.answer = answer
        self.notebooks: List[dict] = []
        self.cwds: List[Any] = []
        self.staged_paths: List[Path] = []
        #: The route each launch came through: "direct" for a launch the converter
        #: made itself, "uv" for one that went through the uv tool runner.
        self.routes: List[str] = []

    def __call__(self, cmd, **kwargs):
        self.routes.append(kwargs.pop("route", "direct"))
        staged = staged_notebook(cmd)
        self.staged_paths.append(staged)
        self.notebooks.append(json.loads(staged.read_text("utf-8")))
        self.cwds.append(kwargs.get("cwd"))
        return self.answer(list(cmd), kwargs)


def like_nbconvert() -> RecordingRunner:
    return RecordingRunner(lambda cmd, kwargs: run_like_nbconvert(cmd))


def nbconvert_double(
    *,
    exit_code: int = 0,
    reported: Sequence[int] = (),
    dropped: Sequence[int] = (),
    kept: Sequence[int] = (),
    bare_report: bool = False,
    outside: bool = False,
    printed: str = CANARY,
    writes_nothing: bool = False,
    only: str = "middle",
) -> RecordingRunner:
    """A nbconvert that converts the staged copy, leaves out the code cells at
    the indexes in *dropped*, and says on stderr that the cells in *reported*
    do not validate (*bare_report*: that the notebook does not, naming no place;
    *outside*: naming a place in the notebook's metadata). It writes the code of
    a cell whose type is not code only for the cells at the indexes in *kept*,
    which it writes whatever their type. The text it prints
    holds *printed*, the CANARY unless a case sets another, where nbformat quotes
    the offending value. The exit code, the report, the dropped and kept cells and
    *writes_nothing* (exit 0 with no output file) apply to the notebook whose
    first cell id starts with *only*; every other notebook is converted cleanly.

    Like nbconvert, it writes the converted file as UTF-8, so a notebook whose
    cell text holds a lone surrogate exits 1 and writes nothing, whatever the
    case sets: the copy it is given decides, not the case."""

    def answer(cmd: list, kwargs: dict) -> subprocess.CompletedProcess:
        staged = staged_notebook(cmd)
        nb = json.loads(staged.read_text("utf-8"))
        cells = nb.get("cells", [])
        is_target = bool(cells) and str(cells[0].get("id", "")).startswith(only)
        stderr = ""
        if is_target and bare_report:
            stderr = "[NbConvertApp] ERROR | Notebook JSON is invalid: " + CANARY + "\n"
        if is_target and outside:
            stderr = (
                "[NbConvertApp] ERROR | Notebook JSON is invalid: '"
                + printed
                + "' is a required property\n\n"
                + "On instance['metadata']['kernelspec']:\n    '"
                + printed
                + "'\n"
            )
        if is_target and reported:
            stderr = (
                "[NbConvertApp] ERROR | Notebook JSON is invalid: '"
                + printed
                + "' is not one of ['code', 'markdown', 'raw']\n\n"
            )
            for index in reported:
                stderr += f"On instance['cells'][{index}]:\n    '{printed}'\n"
        flags = {
            cmd[i]: cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i].startswith("--")
        }
        text = ""
        for index, cell in enumerate(cells):
            if is_target and index in dropped:
                continue
            if cell.get("cell_type") != "code" and not (is_target and index in kept):
                continue
            source = cell.get("source", "")
            text += source if isinstance(source, str) else "".join(source)
        out = Path(flags["--output-dir"]) / (
            flags["--output"].format(notebook_name=staged.stem) + ".py"
        )
        code = exit_code if is_target else 0
        try:
            encoded = text.encode("utf-8")
        except UnicodeEncodeError:
            # A lone surrogate in a cell cannot be written as UTF-8, and a real
            # nbconvert fails there.
            code = 1
        else:
            if not (is_target and writes_nothing):
                out.write_bytes(encoded)
        return subprocess.CompletedProcess(cmd, code, "", stderr)

    return RecordingRunner(answer)


def direct_route(
    monkeypatch, converter: JupyterConverter, runner: Callable
) -> List[object]:
    """Take the direct route with *runner* as nbconvert; returns the process
    starts the guard refused (each case asserts it is empty)."""
    use_stand_in_nbconvert(monkeypatch, converter)
    started = refuse_process_starts(monkeypatch)
    monkeypatch.setattr(f"{JUPYTER}.run_ended_with_the_server", runner)
    return started


def uv_route(
    monkeypatch, converter: JupyterConverter, runner: Callable
) -> List[object]:
    """Take the uv route with *runner* as nbconvert."""
    uv = Mock()
    uv.is_uv_available.return_value = True
    uv.unavailable_reason.return_value = "uv is not installed"
    uv.run_tool.side_effect = lambda **kwargs: runner(
        ["jupyter", "nbconvert", *kwargs["args"]], cwd=kwargs.get("cwd"), route="uv"
    )
    monkeypatch.setattr(uv_tool_runner, "get_uv_tool_runner", lambda: uv)
    converter._nbconvert_route = "uv"
    converter.use_uv_tool = True
    monkeypatch.setattr(f"{JUPYTER}.sandbox_requested", lambda context: False)
    return refuse_process_starts(monkeypatch)


def converted_by_source(context: PluginContext) -> Dict[str, str]:
    """``{notebook path in the tree: text of its converted file}``."""
    return {
        source: (Path(context.work_dir) / converted).read_text("utf-8")
        for converted, source in converted_sources_of(context).items()
    }


def archive_converter(context: PluginContext, **limits: Any) -> ArchiveConverter:
    options: Optional[ArchiveConverterConfigOptions] = (
        ArchiveConverterConfigOptions(**limits) if limits else None
    )
    config = ArchiveConverterConfig(options=options) if options else None
    return ArchiveConverter(context=context, config=config or ArchiveConverterConfig())


def files_extracted(converter: ArchiveConverter) -> Dict[str, bytes]:
    """Every file the converter extracted, keyed by its file name (the member
    names of these cases are unique); the converter's record of its sources is
    not one."""
    root = Path(converter.results_dir)
    found: Dict[str, bytes] = {}
    if not root.exists():
        return found
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != CONVERTED_SOURCES_FILE_NAME:
            found[path.name] = path.read_bytes()
    return found
