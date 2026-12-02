# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""An HTTP MCP server started with no auth header configured logs a warning.

The auth header (``--auth-header-name`` with ``--auth-header-value``, or with the
value read from ``--auth-header-value-file`` or ``--auth-header-value-fd``) is the
HTTP transports' only access control. Without it, every client that can reach the
server's address can use every tool. ``ash mcp`` still starts and serves as it
always has, and it now logs one WARNING, before it serves, that names the address
and the options that turn authentication on.

- The streamable-HTTP and SSE transports log it. stdio, which has no listener, does
  not.
- A server with the header configured, in any of its three forms, does not.
- It is logged before the server is handed to uvicorn, with ``--quiet`` too:
  ``--quiet`` hides the command's console messages, not its log.
- It names the address the server listens on, an IPv6 host in brackets.
- A start that is refused logs none: it never started.
- Nothing else changes: the app is built with the options it was given, and served.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List

import pytest
import typer

from automated_security_helper.cli.mcp import mcp_command

pytestmark = pytest.mark.unit

POSIX = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")

HEADER = "X-Ash-Token"

#: What an operator needs from the warning: the option that names the header, and the
#: two that carry its value without putting it on the command line.
OPTIONS = ("--auth-header-name", "--auth-header-value-file", "--auth-header-value-fd")

TRANSPORTS = ["streamable-http", "sse"]


class _Ctx:
    resilient_parsing = False


def _warnings(capture) -> List[str]:
    """The startup warnings logged so far: the WARNING records that name the option."""
    return [
        record.getMessage()
        for record in capture.records
        if record.levelno == logging.WARNING
        and "--auth-header-name" in record.getMessage()
    ]


@pytest.fixture
def served(monkeypatch, capture) -> Dict[str, Any]:
    """Both app builders and the uvicorn runner replaced, so nothing is built or bound.

    ``built`` is the keyword arguments of each app build; ``served`` counts the runs
    of the server, and ``warned_first`` is how many startup warnings had been logged
    when the server was handed to the runner.
    """
    record: Dict[str, Any] = {"built": [], "served": 0, "warned_first": None}
    for name in ("ASH_MCP_TRANSPORT", "ASH_CONFIG"):
        monkeypatch.delenv(name, raising=False)

    def build(**kwargs):
        record["built"].append(kwargs)
        return object()

    def serve(app, **kwargs):
        record["served"] += 1
        record["warned_first"] = len(_warnings(capture))

    monkeypatch.setattr(
        "automated_security_helper.cli.mcp.build_streamable_http_app", build
    )
    monkeypatch.setattr("automated_security_helper.cli.mcp.build_sse_app", build)
    monkeypatch.setattr("automated_security_helper.cli.mcp._run_uvicorn", serve)
    return record


def _start(**kwargs) -> None:
    """Run the command as ``ash mcp`` does, to whatever end it reaches."""
    options: Dict[str, Any] = {
        "transport": "streamable-http",
        "host": "127.0.0.1",
        "port": 8765,
        "quiet": True,
    }
    options.update(kwargs)
    mcp_command(ctx=_Ctx(), **options)


# -- a server with no auth header ---------------------------------------------


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_an_http_server_with_no_auth_header_logs_one_warning(
    served, capture, transport
) -> None:
    _start(transport=transport)

    warnings = _warnings(capture)
    assert len(warnings) == 1, warnings
    assert served["served"] == 1


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_the_warning_names_the_address_and_the_options_that_turn_authentication_on(
    served, capture, transport
) -> None:
    _start(transport=transport, host="127.0.0.1", port=8765)

    (message,) = _warnings(capture)
    assert "127.0.0.1:8765" in message
    missing = [option for option in OPTIONS if option not in message]
    assert missing == []


@pytest.mark.parametrize(
    ("host", "extra", "address"),
    [
        ("localhost", {}, "localhost:8765"),
        ("::1", {}, "[::1]:8765"),
        ("0.0.0.0", {"allowed_host": ["mcp.example.test"]}, "0.0.0.0:8765"),  # nosec B104
    ],
    ids=["localhost", "ipv6-loopback", "all-interfaces"],
)
def test_the_warning_names_the_address_the_server_listens_on(
    served, capture, host, extra, address
) -> None:
    _start(host=host, **extra)

    (message,) = _warnings(capture)
    assert address in message


@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("quiet", [True, False], ids=["quiet", "not-quiet"])
def test_the_warning_is_logged_before_the_server_is_handed_to_uvicorn(
    served, capture, transport, quiet
) -> None:
    _start(transport=transport, quiet=quiet)

    assert served["served"] == 1
    assert served["warned_first"] == 1


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_the_app_is_still_built_without_authentication_and_served(
    served, transport
) -> None:
    _start(transport=transport)

    (built,) = served["built"]
    assert built["auth_header_name"] is None
    assert built["auth_header_value"] is None
    assert served["served"] == 1


# -- controls: nothing to warn about ------------------------------------------


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_a_server_with_the_header_on_the_command_line_logs_no_warning(
    served, capture, transport
) -> None:
    _start(transport=transport, auth_header_name=HEADER, auth_header_value="tok-a")

    assert _warnings(capture) == []
    assert served["served"] == 1


@POSIX
@pytest.mark.parametrize("transport", TRANSPORTS)
def test_a_server_with_the_value_in_a_file_logs_no_warning(
    tmp_path, served, capture, transport
) -> None:
    path = tmp_path / "header-value"
    path.write_bytes(b"from-a-file\n")
    path.chmod(0o600)

    _start(transport=transport, auth_header_name=HEADER, auth_header_value_file=path)

    assert _warnings(capture) == []
    assert served["served"] == 1


@pytest.mark.parametrize("transport", TRANSPORTS)
def test_a_server_with_the_value_on_a_descriptor_logs_no_warning(
    served, capture, transport
) -> None:
    read_end, write_end = os.pipe()
    os.write(write_end, b"from-a-pipe\n")
    os.close(write_end)

    _start(transport=transport, auth_header_name=HEADER, auth_header_value_fd=read_end)

    assert _warnings(capture) == []
    assert served["served"] == 1


def test_the_stdio_transport_logs_no_warning(monkeypatch, served, capture) -> None:
    """stdio has no listener, so there is nothing for a client to reach."""
    monkeypatch.setattr(
        "automated_security_helper.cli.mcp_server.run_mcp_server", lambda: None
    )

    _start(transport="stdio")

    assert _warnings(capture) == []
    assert served["built"] == []
    assert served["served"] == 0


def test_a_start_that_is_refused_logs_no_warning(served, capture) -> None:
    """A non-loopback host with no allowed host is refused before anything starts."""
    with pytest.raises(typer.Exit):
        _start(host="0.0.0.0")  # nosec B104

    assert _warnings(capture) == []
    assert served["served"] == 0
