"""Helpers shared by the progress-view data-loss modules of this directory.

Import by dotted path:

    from tests.unit.data_loss.mcp_progress.dl_mcp_progress import fake_context
"""

import errno
import threading
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from mcp.server.mcpserver import Context

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.schemas.sarif_schema_model import (
    Message,
    PropertyBag,
    Result,
    Run,
    SarifReport,
    Tool,
    ToolComponent,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    write_bytes,
    write_text,
)

AshConfig.model_rebuild()
AshAggregatedResults.model_rebuild()

RESULT_FILE = "ASH.ScanResults.json"
AGGREGATED_FILE = "ash_aggregated_results.json"


def target_file(output_dir: Path, scanner: str, target: str = "source") -> Path:
    """The per-target results file of *scanner*, its directories made."""
    directory = output_dir / "scanners" / scanner / target
    directory.mkdir(parents=True, exist_ok=True)
    return directory / RESULT_FILE


def write_target_text(
    output_dir: Path, scanner: str, text: str, target: str = "source"
) -> Path:
    return write_text(target_file(output_dir, scanner, target), text)


def write_target_bytes(
    output_dir: Path, scanner: str, data: bytes, target: str = "source"
) -> Path:
    return write_bytes(target_file(output_dir, scanner, target), data)


def write_aggregated_text(output_dir: Path, text: str) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    return write_text(output_dir / AGGREGATED_FILE, text)


def padded_to(text: str, size: int) -> str:
    """*text* followed by spaces so its UTF-8 form is *size* bytes (still valid
    JSON when *text* is)."""
    have = len(text.encode("utf-8"))
    if have > size:
        raise ValueError("the text is longer than the size asked for")
    return text + " " * (size - have)


def with_undecodable_inside(text: str, needle: str) -> bytes:
    """*text* as UTF-8 with bytes no UTF-8 sequence starts with put in the
    middle of the first *needle*."""
    if len(needle) < 2 or needle not in text:
        raise ValueError("the needle must be in the text and two characters long")
    at = text.index(needle) + len(needle) // 2
    return text[:at].encode("utf-8") + UNDECODABLE_UTF8 + text[at:].encode("utf-8")


def fake_context() -> MagicMock:
    ctx = MagicMock(spec=Context)
    ctx.headers = {}
    ctx.info = AsyncMock()
    ctx.debug = AsyncMock()
    ctx.warning = AsyncMock()
    ctx.error = AsyncMock()
    ctx.report_progress = AsyncMock()
    return ctx


def progress_messages(ctx: MagicMock) -> list[str]:
    return [call.kwargs["message"] for call in ctx.report_progress.await_args_list]


def client_texts(ctx: MagicMock, level: str) -> list[str]:
    return [str(call.args[0]) for call in getattr(ctx, level).await_args_list]


def reports_model(additional_reports: dict, sarif=None) -> AshAggregatedResults:
    model = AshAggregatedResults()
    model.ash_config = get_default_config()
    model.additional_reports = additional_reports
    if sarif is not None:
        model.sarif = sarif
    return model


def sarif_for(scanner: str, levels: list[str]) -> SarifReport:
    return SarifReport(
        runs=[
            Run(
                tool=Tool(driver=ToolComponent(name=scanner)),
                results=[
                    Result(
                        ruleId=f"R{index}",
                        level=level,
                        message=Message(text="x"),
                        properties=PropertyBag(scanner_name=scanner),
                    )
                    for index, level in enumerate(levels)
                ],
            )
        ]
    )


def returns_within(seconds: float, function):
    """Run *function* on a daemon thread; fail the test when it is still going
    after *seconds*; re-raise its error."""
    outcome: dict = {}

    def run() -> None:
        try:
            outcome["value"] = function()
        except BaseException as error:  # noqa: BLE001 - handed to the caller
            outcome["error"] = error

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        pytest.fail(f"the call did not return within {seconds} seconds")
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("value")


#: The answers of a platform that will not make a link: no privilege, or a file
#: system with no links. Windows answers no privilege with this error code, whose
#: errno is not one of these. Every other error is a mistake of the test.
_LINK_REFUSED_ERRNOS = (errno.EPERM, errno.EACCES, errno.ENOTSUP)
_WINERROR_PRIVILEGE_NOT_HELD = 1314


def symlink_where_allowed(link: Path, target: Path, *, directory: bool = False) -> None:
    """Make *link* point at *target*, or stop the test where the platform refuses
    links. A link that exists already, or a parent that does not, is a mistake of
    the test and raises."""
    try:
        link.symlink_to(target, target_is_directory=directory)
    except NotImplementedError:
        pytest.skip("this platform does not allow a symbolic link here")
    except OSError as error:
        refused = (
            error.errno in _LINK_REFUSED_ERRNOS
            or getattr(error, "winerror", None) == _WINERROR_PRIVILEGE_NOT_HELD
        )
        if not refused:
            raise
        pytest.skip("this platform does not allow a symbolic link here")
