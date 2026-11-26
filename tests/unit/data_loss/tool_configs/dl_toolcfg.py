"""Group-private helpers for the tool-native configuration data-loss suites."""

from pathlib import Path
from typing import Optional, Union

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from tests.unit.data_loss.dl_kit.dl_mutations import write_bytes, write_text

PluginContext.model_rebuild()


def scan_context(tmp_path: Path, *, config=None) -> PluginContext:
    """A plugin context over ``tmp_path/source`` with output beside it."""
    source = tmp_path / "source"
    source.mkdir(parents=True, exist_ok=True)
    output = tmp_path / "output"
    output.mkdir(parents=True, exist_ok=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=config if config is not None else get_default_config(),
    )


def operator_file(tmp_path: Path, name: str, content: Union[str, bytes]) -> Path:
    """Write an operator-owned file outside the scanned tree."""
    path = tmp_path / "operator" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        return write_bytes(path, content)
    return write_text(path, content)


def line_of(text: str, needle: str, occurrence: int = 1) -> Optional[int]:
    """The 1-based line (counted at LF) of the n-th occurrence of ``needle``."""
    at = -1
    for _ in range(occurrence):
        at = text.find(needle, at + 1)
        if at < 0:
            return None
    return text.count("\n", 0, at) + 1
