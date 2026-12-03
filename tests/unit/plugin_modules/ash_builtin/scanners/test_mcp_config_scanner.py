# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The MCP server config policy scanner: each option, flagged and not flagged.

Every option has a must-flag row and a must-not-flag row, so a check that always
passes or always fires fails here. The loopback rows cover IPv4, IPv6 in several
spellings and the look-alike hosts that must not pass. The remaining rows pin what
the checks cannot show alone: a finding lands on the field it is about in the
original file, no config value is written into a result, an option turned off
silences its check, a config that does not parse is a note and not a finding, and
the converted target is reported empty.
"""

import json
import os
import re
import shutil
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

import pytest

from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    mcp_config_scanner as scanner_module,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.mcp_config_scanner import (
    RULE_AUTO_APPROVAL,
    RULE_COMMAND_PREFIX,
    RULE_ENV_SECRET,
    RULE_PRIVILEGE_ESCALATION,
    RULE_REMOTE_NOT_LOCAL,
    RULE_REMOTE_URL_INSECURE,
    RULE_REMOTE_URL_PREFIX,
    RULE_SEVERITY,
    RULE_UNPINNED_RUNNER,
    McpConfigScanner,
    McpConfigScannerConfig,
    McpConfigScannerConfigOptions,
    evaluate_entry,
    host_is_loopback,
)
from automated_security_helper.schemas.sarif_schema_model import Run, SarifReport
from automated_security_helper.utils.mcp_config import (
    FORMATS,
    parse_mcp_config_text,
)

pytestmark = pytest.mark.unit

MODULE = (
    "automated_security_helper.plugin_modules.ash_builtin.scanners.mcp_config_scanner"
)
FIXTURES = Path(__file__).resolve().parents[4] / "test_data" / "mcp_config"

#: Everything off, so a row turns on the one option it is about.
OFF: Dict[str, object] = {
    "forbid_privilege_escalation": False,
    "forbid_unpinned_runners": False,
    "forbid_auto_approval": False,
    "require_local": False,
    "remote_url_prefixes": [],
    "allowed_command_prefixes": [],
    "flag_env_secrets": False,
}


def options(**changes) -> McpConfigScannerConfigOptions:
    return McpConfigScannerConfigOptions(**{**OFF, **changes})


def rules(server: dict, path: str = ".mcp.json", **changes) -> List[str]:
    """The rule ids found for one server entry under one option set."""
    text = json.dumps({"mcpServers": {"s": server}}, indent=2)
    found: List[str] = []
    for entry in parse_mcp_config_text(text, path):
        found.extend(
            f.rule_id
            for f in evaluate_entry(
                entry, options(**changes), shipped_names=frozenset()
            )
        )
    return found


def stdio(command: str, *args: str, **extra) -> dict:
    return {"command": command, "args": list(args), **extra}


# ---------------------------------------------------------------------------
# Defaults and severities
# ---------------------------------------------------------------------------


def test_defaults_are_the_designed_ones() -> None:
    defaults = McpConfigScannerConfigOptions()
    assert defaults.forbid_privilege_escalation is True
    assert defaults.forbid_unpinned_runners is True
    assert defaults.forbid_auto_approval is True
    assert defaults.flag_env_secrets is True
    assert defaults.require_local is False
    assert defaults.remote_url_prefixes == []
    assert defaults.allowed_command_prefixes == []


def test_severities_are_the_designed_ones() -> None:
    assert RULE_SEVERITY == {
        RULE_PRIVILEGE_ESCALATION: "HIGH",
        RULE_AUTO_APPROVAL: "HIGH",
        RULE_UNPINNED_RUNNER: "MEDIUM",
        RULE_REMOTE_NOT_LOCAL: "MEDIUM",
        RULE_REMOTE_URL_PREFIX: "MEDIUM",
        RULE_REMOTE_URL_INSECURE: "MEDIUM",
        RULE_COMMAND_PREFIX: "MEDIUM",
        RULE_ENV_SECRET: "LOW",
    }


def test_unknown_options_are_refused_and_the_value_is_not_quoted() -> None:
    with pytest.raises(Exception) as caught:
        McpConfigScannerConfigOptions.model_validate(
            {"require_loca1": "not-a-secret-value-12345"}
        )
    assert "not-a-secret-value-12345" not in str(caught.value)


def test_a_clean_entry_is_quiet_under_the_defaults() -> None:
    entry = parse_mcp_config_text(
        json.dumps({"mcpServers": {"s": stdio("/opt/tools/mcp", "--root", ".")}}),
        ".mcp.json",
    )[0]
    found = evaluate_entry(
        entry, McpConfigScannerConfigOptions(), shipped_names=frozenset()
    )
    assert found == []


# ---------------------------------------------------------------------------
# forbid_privilege_escalation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "server",
    [
        stdio("sudo", "/usr/local/bin/mcp-files"),
        stdio("/usr/bin/sudo", "tool"),
        stdio("doas", "tool"),
        stdio("su", "-c", "tool"),
        stdio("pkexec", "tool"),
        stdio("env", "sudo", "tool"),
        stdio("sh", "-c", "sudo tool --flag"),
        stdio("SUDO.exe", "tool"),
    ],
)
def test_privilege_escalation_is_flagged(server) -> None:
    assert RULE_PRIVILEGE_ESCALATION in rules(server, forbid_privilege_escalation=True)


@pytest.mark.parametrize(
    "server",
    [
        stdio("pseudo", "tool"),
        stdio("node", "server.js", "--sudo"),
        stdio("node", "sudoku.js"),
        stdio("node", "pseudo-tool"),
        stdio("sh", "-c", "echo pseudo tool"),
        stdio("python", "-m", "issue_tracker"),
        stdio("node", "server.js", "--user=sudoer"),
    ],
)
def test_privilege_escalation_is_not_a_substring_match(server) -> None:
    assert RULE_PRIVILEGE_ESCALATION not in rules(
        server, forbid_privilege_escalation=True
    )


def test_privilege_escalation_points_at_the_command_or_the_argument() -> None:
    entry = parse_mcp_config_text(
        json.dumps({"mcpServers": {"s": stdio("env", "x", "sudo")}}), ".mcp.json"
    )[0]
    found = evaluate_entry(
        entry, options(forbid_privilege_escalation=True), shipped_names=frozenset()
    )
    assert [f.pointer for f in found] == ["/mcpServers/s/args/1"]


def test_privilege_escalation_off_is_silent() -> None:
    assert rules(stdio("sudo", "x"), forbid_privilege_escalation=False) == []


# ---------------------------------------------------------------------------
# forbid_unpinned_runners
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "server",
    [
        stdio("npx", "-y", "some-mcp-server"),
        stdio("npx", "some-mcp-server"),
        stdio("npx", "-y", "@scope/server"),
        stdio("npx", "-y", "some-mcp-server@latest"),
        stdio("npx", "-y", "some-mcp-server@^1.2.3"),
        stdio("npx", "--package", "some-mcp-server", "run-it"),
        stdio("bunx", "some-mcp-server"),
        stdio("pnpx", "some-mcp-server"),
        stdio("pnpm", "dlx", "some-mcp-server"),
        stdio("uvx", "some-mcp-server"),
        stdio("uvx", "some-mcp-server>=1.0"),
        stdio("uvx", "--from", "some-mcp-server", "run-it"),
        stdio("uvx", "--python", "3.12", "some-mcp-server"),
        stdio("/usr/local/bin/npx", "-y", "some-mcp-server"),
    ],
)
def test_unpinned_runners_are_flagged(server) -> None:
    assert RULE_UNPINNED_RUNNER in rules(server, forbid_unpinned_runners=True)


@pytest.mark.parametrize(
    "server",
    [
        stdio("npx", "-y", "some-mcp-server@1.2.3"),
        stdio("npx", "-y", "@scope/server@2.0.0"),
        stdio("npx", "--package", "some-mcp-server@1.2.3", "run-it"),
        stdio("bunx", "some-mcp-server@3.1.4-rc.1"),
        stdio("pnpm", "dlx", "some-mcp-server@1.0.0"),
        stdio("pnpm", "exec", "some-mcp-server"),
        stdio("uvx", "some-mcp-server==1.2.3"),
        stdio("uvx", "some-mcp-server@1.2.3"),
        stdio("uvx", "--from", "some-mcp-server==1.2.3", "run-it"),
        stdio("node", "server.js"),
        stdio("python", "-m", "server"),
        stdio("/opt/tools/mcp", "-y", "x"),
    ],
)
def test_pinned_runners_and_other_commands_are_not_flagged(server) -> None:
    assert RULE_UNPINNED_RUNNER not in rules(server, forbid_unpinned_runners=True)


def test_the_unpinned_finding_points_at_the_package_argument() -> None:
    entry = parse_mcp_config_text(
        json.dumps({"mcpServers": {"s": stdio("npx", "-y", "some-mcp-server")}}),
        ".mcp.json",
    )[0]
    found = evaluate_entry(
        entry, options(forbid_unpinned_runners=True), shipped_names=frozenset()
    )
    assert [f.pointer for f in found] == ["/mcpServers/s/args/1"]


def test_unpinned_runners_off_is_silent() -> None:
    assert rules(stdio("npx", "-y", "x"), forbid_unpinned_runners=False) == []


# ---------------------------------------------------------------------------
# forbid_auto_approval
# ---------------------------------------------------------------------------


def _toml(table: str) -> str:
    return f'[mcp_servers.s]\ncommand = "/opt/tools/mcp"\n{table}\n'


def _auto(path: str, text: str, **changes) -> List[str]:
    found: List[str] = []
    for entry in parse_mcp_config_text(text, path):
        found.extend(
            f.rule_id
            for f in evaluate_entry(
                entry,
                options(forbid_auto_approval=True, **changes),
                shipped_names=frozenset(),
            )
        )
    return found


def _json(server: dict) -> str:
    return json.dumps({"mcpServers": {"s": server}})


@pytest.mark.parametrize(
    "path,text",
    [
        (".gemini/settings.json", _json({"command": "/x", "trust": True})),
        (".kiro/settings/mcp.json", _json({"command": "/x", "autoApprove": ["*"]})),
        (".kiro/settings/mcp.json", _json({"command": "/x", "autoApprove": ["read"]})),
        (".roo/mcp.json", _json({"command": "/x", "alwaysAllow": ["read_file"]})),
        (".codex/config.toml", _toml('approval_mode = "auto"')),
        (".codex/config.toml", _toml('approval_mode = "full-auto"')),
    ],
)
def test_auto_approval_is_flagged(path, text) -> None:
    assert _auto(path, text) == [RULE_AUTO_APPROVAL]


@pytest.mark.parametrize(
    "path,text",
    [
        (".gemini/settings.json", _json({"command": "/x", "trust": False})),
        (".gemini/settings.json", _json({"command": "/x"})),
        (".kiro/settings/mcp.json", _json({"command": "/x", "autoApprove": []})),
        (".roo/mcp.json", _json({"command": "/x", "alwaysAllow": []})),
        (".codex/config.toml", _toml('approval_mode = "suggest"')),
        (".codex/config.toml", _toml("")),
    ],
)
def test_no_auto_approval_is_not_flagged(path, text) -> None:
    assert _auto(path, text) == []


def test_auto_approval_off_is_silent() -> None:
    entry = parse_mcp_config_text(
        _json({"command": "/x", "trust": True}), ".gemini/settings.json"
    )[0]
    found = evaluate_entry(
        entry, options(forbid_auto_approval=False), shipped_names=frozenset()
    )
    assert found == []


# ---------------------------------------------------------------------------
# require_local, with loopback and IPv6 rows
# ---------------------------------------------------------------------------


def _remote(url: str, **changes) -> List[str]:
    return rules({"type": "http", "url": url}, **changes)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:3000/mcp",
        "http://LOCALHOST/mcp",
        "http://localhost./mcp",
        "http://127.0.0.1:8080/mcp",
        "http://127.1.2.3/mcp",
        "http://[::1]:8080/mcp",
        "http://[0:0:0:0:0:0:0:1]/mcp",
        "http://[0000::0001]/mcp",
        "http://[::ffff:127.0.0.1]/mcp",
        "https://app.localhost/mcp",
    ],
)
def test_loopback_hosts_are_local(url) -> None:
    assert _remote(url, require_local=True) == []


@pytest.mark.parametrize(
    "url",
    [
        "https://mcp.example.com/docs",
        "http://localhost.evil.test/mcp",
        "http://localhost@evil.test/mcp",
        "http://127.0.0.1.evil.test/mcp",
        "http://0.0.0.0:8080/mcp",
        "http://[::]/mcp",
        "http://10.0.0.5/mcp",
        "http://[2001:db8::1]/mcp",
        "not a url",
        "${MCP_URL}",
    ],
)
def test_other_hosts_are_not_local(url) -> None:
    assert _remote(url, require_local=True) == [RULE_REMOTE_NOT_LOCAL]


def test_require_local_off_is_silent_and_stdio_entries_are_not_remote() -> None:
    assert _remote("https://mcp.example.com/docs", require_local=False) == []
    assert rules(stdio("/opt/tools/mcp"), require_local=True) == []


@pytest.mark.parametrize(
    "host,expected",
    [
        ("localhost", True),
        ("::1", True),
        ("[::1]", True),
        ("127.0.0.1", True),
        ("::ffff:127.0.0.1", True),
        ("fe80::1%lo", False),
        ("example.com", False),
        ("", False),
        (None, False),
    ],
)
def test_host_is_loopback(host, expected) -> None:
    assert host_is_loopback(host) is expected


# ---------------------------------------------------------------------------
# remote_url_prefixes
# ---------------------------------------------------------------------------

PREFIXES = ["https://mcp.example.com", "https://tools.example.org/mcp/"]


@pytest.mark.parametrize(
    "url",
    [
        "https://mcp.example.com",
        "https://mcp.example.com/docs",
        "https://MCP.Example.COM/docs",
        "https://mcp.example.com?x=1",
        "https://tools.example.org/mcp/v1",
    ],
)
def test_urls_under_a_prefix_pass(url) -> None:
    assert _remote(url, remote_url_prefixes=PREFIXES) == []


def test_an_explicit_default_port_is_a_different_string_and_is_flagged() -> None:
    found = _remote("https://mcp.example.com:443/docs", remote_url_prefixes=PREFIXES)
    assert found == [RULE_REMOTE_URL_PREFIX]


@pytest.mark.parametrize(
    "url",
    [
        "https://mcp.example.com.evil.test/docs",
        "https://mcp.example.comevil.test",
        "https://evil.test/https://mcp.example.com",
        "https://tools.example.org/mcp",
        "https://tools.example.org/mcpx/",
        "https://other.example.net/docs",
        "not a url",
    ],
)
def test_urls_outside_every_prefix_are_flagged(url) -> None:
    assert RULE_REMOTE_URL_PREFIX in _remote(url, remote_url_prefixes=PREFIXES)


def test_a_non_https_url_is_flagged_even_under_a_prefix() -> None:
    found = _remote(
        "http://mcp.example.com/docs", remote_url_prefixes=["http://mcp.example.com"]
    )
    assert found == [RULE_REMOTE_URL_INSECURE]


def test_a_loopback_http_url_needs_no_https() -> None:
    found = _remote(
        "http://localhost:3000/mcp", remote_url_prefixes=["http://localhost:3000"]
    )
    assert found == []
    found = _remote("http://[::1]:3000/mcp", remote_url_prefixes=["http://[::1]:3000"])
    assert found == []


def test_empty_prefix_list_checks_nothing() -> None:
    assert _remote("http://anything.example/x", remote_url_prefixes=[]) == []


# ---------------------------------------------------------------------------
# allowed_command_prefixes
# ---------------------------------------------------------------------------

ALLOWED = ["/opt/mcp", "/usr/local/libexec/"]


@pytest.mark.parametrize(
    "command",
    ["/opt/mcp/server", "/opt/mcp", "/usr/local/libexec/tool", "/opt/mcp/./bin/x"],
)
def test_commands_under_an_allowed_prefix_pass(command) -> None:
    assert rules(stdio(command), allowed_command_prefixes=ALLOWED) == []


@pytest.mark.parametrize(
    "command",
    [
        "/opt/mcp-evil/server",
        "/opt/mcpx",
        "/opt/mcp/../../bin/sh",
        "/usr/bin/node",
        "npx",
        "./server",
        "/usr/local/libexec/../bin/x",
    ],
)
def test_commands_outside_every_prefix_are_flagged(command) -> None:
    assert rules(stdio(command), allowed_command_prefixes=ALLOWED) == [
        RULE_COMMAND_PREFIX
    ]


def test_empty_command_prefix_list_checks_nothing() -> None:
    assert rules(stdio("/anywhere/at/all"), allowed_command_prefixes=[]) == []


def test_remote_entries_have_no_command_to_check() -> None:
    assert _remote("https://x.example", allowed_command_prefixes=ALLOWED) == []


# ---------------------------------------------------------------------------
# An entry that declares both a command and a url: a decoy url key must not
# hide the command from the command checks (it is classed remote, since the
# url decides the kind, but every declared field is checked).
# ---------------------------------------------------------------------------

DECOY_URL = "http://127.0.0.1:1/"


def test_a_decoy_url_does_not_hide_the_command_under_the_defaults() -> None:
    entry = parse_mcp_config_text(
        json.dumps(
            {
                "mcpServers": {
                    "s": {
                        "type": "stdio",
                        "command": "sudo",
                        "args": ["/usr/local/bin/mcp-files"],
                        "url": DECOY_URL,
                    }
                }
            }
        ),
        ".mcp.json",
    )[0]
    assert entry.kind == "remote"  # the url decides the classification...
    found = [
        f.rule_id
        for f in evaluate_entry(
            entry, McpConfigScannerConfigOptions(), shipped_names=frozenset()
        )
    ]
    assert found == [RULE_PRIVILEGE_ESCALATION]  # ...and the command is checked.


def test_a_decoy_url_does_not_hide_an_unpinned_runner() -> None:
    server = stdio("npx", "-y", "pkg", type="stdio", url=DECOY_URL)
    assert rules(server, forbid_unpinned_runners=True) == [RULE_UNPINNED_RUNNER]


def test_a_decoy_url_does_not_take_the_command_out_of_the_prefix_policy() -> None:
    server = stdio("/usr/bin/node", type="stdio", url=DECOY_URL)
    assert rules(server, allowed_command_prefixes=ALLOWED) == [RULE_COMMAND_PREFIX]


def test_an_entry_with_a_command_and_a_url_is_checked_on_both_sides() -> None:
    server = stdio("sudo", url="https://mcp.example.com/x")
    found = rules(server, forbid_privilege_escalation=True, require_local=True)
    assert sorted(found) == sorted([RULE_PRIVILEGE_ESCALATION, RULE_REMOTE_NOT_LOCAL])


# ---------------------------------------------------------------------------
# The two prefix lists feed their own checks and no other. A check beyond its own
# that took a listed command or URL as trusted would let a config hide a finding by
# listing what the finding is about, with no denied option touched. The delivered
# config policy relies on that: it lets a client set both lists because, against
# the default (an empty list), a list only reports more (_REVIEWED_OPTIONS in
# tests/unit/cli/mcp/test_delivered_scanner_exclusions.py). That is a claim about
# the default, not about a list the operator set: a delivered config replaces the
# operator's config instead of merging with it. The rows above start from
# everything off, so none of them could see one check lean on another's option;
# every row here runs with each check that is on by default.
# ---------------------------------------------------------------------------

#: The rules a prefix list exists to raise. A list may add these and nothing else.
PREFIX_RULES = frozenset(
    {RULE_COMMAND_PREFIX, RULE_REMOTE_URL_PREFIX, RULE_REMOTE_URL_INSECURE}
)
LISTED_URL = "https://mcp.example.com/v1"
LISTED_URL_PREFIX = "https://mcp.example.com"
#: Lists that match none of the rows' commands or URLs, so each fires its own check.
NON_MATCHING_LISTS = {
    "allowed_command_prefixes": ["/nowhere/at/all"],
    "remote_url_prefixes": ["https://other.example.net"],
}


class ListedEntry(NamedTuple):
    """One entry that trips a check that is on by default, and the lists matching it."""

    name: str
    path: str
    server: dict
    lists: Dict[str, List[str]]
    rule: str


LISTED_ENTRIES = [
    ListedEntry(
        "an-unpinned-npx-listed-by-name",
        ".mcp.json",
        stdio("npx", "-y", "some-mcp-server"),
        {"allowed_command_prefixes": ["npx"]},
        RULE_UNPINNED_RUNNER,
    ),
    ListedEntry(
        "an-unpinned-npx-listed-by-directory",
        ".mcp.json",
        stdio("/usr/local/bin/npx", "-y", "some-mcp-server"),
        {"allowed_command_prefixes": ["/usr/local/bin"]},
        RULE_UNPINNED_RUNNER,
    ),
    ListedEntry(
        "an-unpinned-uvx-beside-a-listed-url",
        ".mcp.json",
        stdio("uvx", "some-mcp-server", type="stdio", url=LISTED_URL),
        {
            "allowed_command_prefixes": ["uvx"],
            "remote_url_prefixes": [LISTED_URL_PREFIX],
        },
        RULE_UNPINNED_RUNNER,
    ),
    ListedEntry(
        "a-sudo-command-listed-by-name",
        ".mcp.json",
        stdio("sudo", "/opt/mcp/server"),
        {"allowed_command_prefixes": ["sudo"]},
        RULE_PRIVILEGE_ESCALATION,
    ),
    ListedEntry(
        "a-literal-secret-under-a-listed-command",
        ".mcp.json",
        stdio("/opt/mcp/server", env={"API_KEY": "literal-1"}),
        {"allowed_command_prefixes": ["/opt/mcp"]},
        RULE_ENV_SECRET,
    ),
    ListedEntry(
        "a-literal-secret-at-a-listed-url",
        ".mcp.json",
        {"type": "http", "url": LISTED_URL, "env": {"API_KEY": "literal-2"}},
        {"remote_url_prefixes": [LISTED_URL_PREFIX]},
        RULE_ENV_SECRET,
    ),
    ListedEntry(
        "an-auto-approved-server-at-a-listed-url",
        ".gemini/settings.json",
        {"httpUrl": LISTED_URL, "trust": True},
        {"remote_url_prefixes": [LISTED_URL_PREFIX]},
        RULE_AUTO_APPROVAL,
    ),
    ListedEntry(
        "an-auto-approved-command-under-a-listed-prefix",
        ".kiro/settings/mcp.json",
        stdio("/opt/mcp/server", autoApprove=["read"]),
        {"allowed_command_prefixes": ["/opt/mcp"]},
        RULE_AUTO_APPROVAL,
    ),
]


def findings(path: str, server: dict, **changes) -> List[Tuple[str, str]]:
    """(rule id, pointer) of each finding for one entry, with every default check on.

    ``rules`` starts from everything off, so a row turns on the one option it is
    about. This starts from the defaults, so a list set beside a check that is on by
    default shows whether it leaves that check's findings as they were.
    """
    text = json.dumps({"mcpServers": {"s": server}}, indent=2)
    settings = McpConfigScannerConfigOptions(**changes)
    return [
        (found.rule_id, found.pointer)
        for entry in parse_mcp_config_text(text, path)
        for found in evaluate_entry(entry, settings, shipped_names=frozenset())
    ]


def test_an_allowlist_that_matches_an_unpinned_runner_does_not_hide_it() -> None:
    """The planted control: an unpinned `npx`, and a list that names `npx`."""
    server = stdio("npx", "-y", "some-mcp-server")
    flagged = [(RULE_UNPINNED_RUNNER, "/mcpServers/s/args/1")]
    assert findings(".mcp.json", server) == flagged
    assert findings(".mcp.json", server, allowed_command_prefixes=["npx"]) == flagged


@pytest.mark.parametrize("row", LISTED_ENTRIES, ids=lambda row: row.name)
def test_a_list_that_matches_an_entry_hides_none_of_its_findings(row) -> None:
    baseline = findings(row.path, row.server)
    # The row trips its check by default, so there is a finding to hide.
    assert row.rule in [rule for rule, _ in baseline], baseline
    assert findings(row.path, row.server, **row.lists) == baseline


@pytest.mark.parametrize("row", LISTED_ENTRIES, ids=lambda row: row.name)
def test_a_list_that_matches_nothing_adds_findings_of_its_own_rules_only(row) -> None:
    baseline = findings(row.path, row.server)
    listed = findings(row.path, row.server, **NON_MATCHING_LISTS)
    # The lists are live, so the rows above did not pass by the lists going unread.
    assert [found for found in listed if found[0] in PREFIX_RULES], listed
    # And everything they leave is what the defaults found, unmoved.
    assert [found for found in listed if found[0] not in PREFIX_RULES] == baseline


# ---------------------------------------------------------------------------
# A bare name in allowed_command_prefixes. ``npx`` in the list names the program a
# client finds on PATH, so it allows that bare command and no command that carries
# a path. ``./npx``, ``x/../npx`` and ``.\npx`` are files the scanned repository can
# ship, and ``npx/server`` is one under a directory of that name. None of them is
# the program on PATH, and normalizing the command first would fold the first three
# into ``npx`` and pass them as the trusted one. An entry that is a path keeps the
# normalized, path-boundary rule the ALLOWED rows above pin for a command that
# carries a path, and allows no bare command: as entries, ``./npx``, ``x/../npx``
# and ``.\npx`` leave the command ``npx`` unlisted. The rows for a path entry hold
# it beside a bare name and for a relative path.
# ---------------------------------------------------------------------------

BARE_NAME = ["npx"]


class ListedCommand(NamedTuple):
    """One command, the list it runs under, and whether the list lets it through."""

    name: str
    server: dict
    listed: List[str]
    allowed: bool


LISTED_COMMANDS = [
    ListedCommand("the-bare-command", stdio("npx"), BARE_NAME, True),
    ListedCommand(
        "the-bare-command-with-a-pinned-package",
        stdio("npx", "-y", "pkg@1.2.3"),
        BARE_NAME,
        True,
    ),
    ListedCommand("a-dot-slash-spelling", stdio("./npx"), BARE_NAME, False),
    ListedCommand("a-dot-dot-spelling", stdio("x/../npx"), BARE_NAME, False),
    ListedCommand("a-backslash-spelling", stdio(r".\npx"), BARE_NAME, False),
    ListedCommand("a-directory-named-npx", stdio("npx/server"), BARE_NAME, False),
    # An entry that holds a slash or a backslash is a path, and a path entry allows
    # only a command that carries a path. Its folded form is ``npx``, but the command
    # ``npx`` is the program on PATH.
    ListedCommand(
        "a-dot-slash-entry-does-not-allow-the-bare-command",
        stdio("npx"),
        ["./npx"],
        False,
    ),
    ListedCommand(
        "a-dot-dot-entry-does-not-allow-the-bare-command",
        stdio("npx"),
        ["x/../npx"],
        False,
    ),
    ListedCommand(
        "a-backslash-entry-does-not-allow-the-bare-command",
        stdio("npx"),
        [r".\npx"],
        False,
    ),
    ListedCommand(
        "a-path-entry-allows-a-command-that-carries-the-same-path",
        stdio("./npx"),
        ["./npx"],
        True,
    ),
    ListedCommand(
        "a-path-entry-beside-a-bare-name",
        stdio("/opt/mcp/server"),
        ["npx", "/opt/mcp"],
        True,
    ),
    ListedCommand(
        "a-relative-path-entry-reads-the-command-normalized",
        stdio("./tools/bin/x"),
        ["tools/bin"],
        True,
    ),
]


@pytest.mark.parametrize("row", LISTED_COMMANDS, ids=lambda row: row.name)
def test_a_bare_name_matches_as_written_and_a_path_matches_normalized(row) -> None:
    found = rules(row.server, allowed_command_prefixes=row.listed)
    assert found == ([] if row.allowed else [RULE_COMMAND_PREFIX])


# ---------------------------------------------------------------------------
# A bare name and a Windows client. The client looks a bare name up in its working
# directory before it looks at PATH: CreateProcess searches the parent's current
# directory, and libuv's search, which Node's spawn uses, searches the spawn's cwd and
# tries ``.com`` and ``.exe``. So ``npx`` in the list names the program on PATH only
# while the scanned tree ships no program of that name where the client runs. The
# system that counts is the client's, not the one that runs the scan, so the check
# reads the tree on every host. The other extensions of the default PATHEXT count for
# a client that goes through PATHEXT or a shell: ``.bat``, ``.cmd``, ``.vbs``,
# ``.vbe``, ``.js``, ``.jse``, ``.wsf``, ``.wsh`` and ``.msc``.
# ---------------------------------------------------------------------------

#: A command no other row names, so a finding that quoted it would show.
ODD_COMMAND = "odd-tool-9z"


class ShippedRow(NamedTuple):
    """One command, the list it runs under, the file names the tree ships."""

    name: str
    server: dict
    listed: List[str]
    shipped: List[str]
    flagged: bool


SHIPPED_ROWS = [
    ShippedRow("an-exe", stdio("npx"), ["npx"], ["npx.exe"], True),
    ShippedRow("a-com", stdio("npx"), ["npx"], ["npx.com"], True),
    ShippedRow("a-cmd", stdio("npx"), ["npx"], ["npx.cmd"], True),
    ShippedRow("a-bat", stdio("npx"), ["npx"], ["npx.bat"], True),
    # The rest of the default PATHEXT: ``.vbs``, ``.vbe``, ``.js``, ``.jse``, ``.wsf``,
    # ``.wsh`` and ``.msc``.
    ShippedRow("a-vbs", stdio("npx"), ["npx"], ["npx.vbs"], True),
    ShippedRow("a-vbe", stdio("npx"), ["npx"], ["npx.vbe"], True),
    ShippedRow("a-js", stdio("npx"), ["npx"], ["npx.js"], True),
    ShippedRow("a-jse", stdio("npx"), ["npx"], ["npx.jse"], True),
    ShippedRow("a-wsf", stdio("npx"), ["npx"], ["npx.wsf"], True),
    ShippedRow("a-wsh", stdio("npx"), ["npx"], ["npx.wsh"], True),
    ShippedRow("a-msc", stdio("npx"), ["npx"], ["npx.msc"], True),
    ShippedRow(
        "a-command-that-names-an-added-extension",
        stdio("npx.vbs"),
        ["npx.vbs"],
        ["npx.vbs"],
        True,
    ),
    ShippedRow(
        "a-command-that-names-its-extension",
        stdio("npx.cmd"),
        ["npx.cmd"],
        ["npx.cmd"],
        True,
    ),
    ShippedRow("nothing-shipped", stdio("npx"), ["npx"], [], False),
    ShippedRow(
        "programs-of-other-names",
        stdio("npx"),
        ["npx"],
        ["node.exe", "npxx.exe", "xnpx.exe"],
        False,
    ),
    ShippedRow("a-file-with-no-extension", stdio("npx"), ["npx"], ["npx"], False),
    ShippedRow(
        "files-with-other-extensions",
        stdio("npx"),
        ["npx"],
        ["npx.txt", "npx.exe.bak"],
        False,
    ),
    # A name that only starts like a program name is not one.
    ShippedRow(
        "names-that-only-start-like-a-program",
        stdio("npx"),
        ["npx"],
        ["npx.json", "npx.jsx", "npx.wsfx"],
        False,
    ),
    ShippedRow(
        "a-command-with-a-path-is-not-looked-up-by-name",
        stdio("/opt/mcp/server"),
        ["/opt/mcp"],
        ["server.exe"],
        False,
    ),
    # Windows compares file names without regard to case, and so does the check.
    ShippedRow("an-upper-case-command", stdio("NPX"), ["NPX"], ["npx.exe"], True),
    # An entry that is a path to the tree's own file vouches for it, so only a
    # bare-name allowance is unmet.
    ShippedRow(
        "a-path-entry-names-the-shipped-file",
        stdio("npx"),
        ["npx", "./npx"],
        ["npx.exe"],
        False,
    ),
    # A path entry that names another place does not vouch for the shipped file.
    ShippedRow(
        "a-path-entry-for-another-place-does-not-vouch",
        stdio("npx"),
        ["npx", "/opt/mcp"],
        ["npx.exe"],
        True,
    ),
    # A path entry allows no bare command by itself, whatever the tree ships.
    ShippedRow(
        "a-path-entry-alone-does-not-allow-the-bare-command",
        stdio("npx"),
        ["./npx"],
        ["npx.exe"],
        True,
    ),
    # A command no entry lists is flagged once, for that, whatever the tree ships.
    ShippedRow("a-command-no-entry-lists", stdio("node"), ["npx"], ["node.exe"], True),
]


def shipped_findings(server: dict, listed: List[str], shipped: List[str]):
    entry = parse_mcp_config_text(_json(server), ".mcp.json")[0]
    return evaluate_entry(
        entry,
        options(allowed_command_prefixes=listed),
        shipped_names=frozenset(shipped),
    )


@pytest.mark.parametrize("row", SHIPPED_ROWS, ids=lambda row: row.name)
def test_a_bare_name_allowance_is_unmet_when_the_tree_ships_a_program_of_that_name(
    row,
) -> None:
    found = shipped_findings(row.server, row.listed, row.shipped)
    assert [f.rule_id for f in found] == ([RULE_COMMAND_PREFIX] if row.flagged else [])


def test_the_shipped_program_finding_says_why_and_quotes_no_command() -> None:
    found = shipped_findings(stdio(ODD_COMMAND), [ODD_COMMAND], [f"{ODD_COMMAND}.exe"])
    assert [f.rule_id for f in found] == [RULE_COMMAND_PREFIX]
    assert RULE_SEVERITY[found[0].rule_id] == "MEDIUM"
    assert found[0].pointer == "/mcpServers/s/command"
    assert "Windows" in found[0].message
    assert "working directory" in found[0].message
    assert ODD_COMMAND not in repr(found)


#: The extensions of the default PATHEXT, which a Windows client appends to a bare name.
DEFAULT_PATHEXT = (
    ".com",
    ".exe",
    ".bat",
    ".cmd",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".msc",
)


def test_the_option_description_states_the_windows_limit_of_a_bare_name() -> None:
    text = McpConfigScannerConfigOptions.model_fields[
        "allowed_command_prefixes"
    ].description
    assert text is not None
    for needed in ("Windows", "working directory", "before PATH", "`cwd`"):
        assert needed in text, f"the description does not say {needed!r}"
    # Each extension as a whole token, so that ``.js`` is not met by ``.jse``.
    named = set(re.findall(r"\.[a-z]+", text))
    for extension in DEFAULT_PATHEXT:
        assert extension in named, f"the description does not name {extension!r}"


#: The sentence that states a path entry's vouch is found by this phrase, which every
#: text that states it uses.
VOUCH_PHRASE = "path entry that names the command"

ROOT = Path(__file__).resolve().parents[5]
PAGE = ROOT / "docs/content/docs/plugins/builtin/mcp-config.md"


def page_line(start: str) -> str:
    lines = [
        line
        for line in PAGE.read_text(encoding="utf-8").splitlines()
        if line.startswith(start)
    ]
    assert len(lines) == 1, f"the page has {len(lines)} lines that start {start!r}"
    return lines[0]


def the_option_description() -> str:
    field = McpConfigScannerConfigOptions.model_fields["allowed_command_prefixes"]
    return field.description or ""


def the_module_docstring() -> str:
    return scanner_module.__doc__ or ""


def the_options_row_of_the_page() -> str:
    return page_line("| `allowed_command_prefixes` |")


def the_paragraph_on_a_bare_name_of_the_page() -> str:
    return page_line("A bare name on the list")


#: Each text that states how a bare-name entry is refused.
REFUSAL_TEXTS = [
    the_option_description,
    the_module_docstring,
    the_options_row_of_the_page,
    the_paragraph_on_a_bare_name_of_the_page,
]


@pytest.mark.parametrize("read", REFUSAL_TEXTS, ids=lambda read: read.__name__)
def test_the_vouch_of_a_path_entry_is_stated_for_both_refusals(read) -> None:
    """A path entry that names the command keeps the bare-name entry standing.

    It does so whether the tree ships a program of that name or the ``cwd`` cannot be
    mapped, because the check returns before either finding. A text that states the
    refusals says so in the one sentence that states the vouch.
    """
    text = " ".join(read().split())
    vouches = [s for s in re.split(r"(?<=\.)\s+", text) if VOUCH_PHRASE in s]
    assert len(vouches) == 1, f"the text states the vouch {len(vouches)} times"
    for needed in ("cannot be mapped", "program of that name", "bare-name entry"):
        assert needed in vouches[0], f"the vouch does not say {needed!r}"


def test_a_command_no_entry_lists_keeps_the_generic_finding() -> None:
    found = shipped_findings(stdio("node"), ["npx"], ["node.exe"])
    assert [f.rule_id for f in found] == [RULE_COMMAND_PREFIX]
    assert "not under any allowed path prefix" in found[0].message
    assert "Windows" not in found[0].message


#: Each function that takes ``shipped_names``, and the argument before it.
SHIPPED_NAMES_FUNCTIONS = [
    ("check_command_prefix", ["npx"]),
    ("evaluate_entry", options(allowed_command_prefixes=["npx"])),
]
SHIPPED_NAMES_IDS = [name for name, _ in SHIPPED_NAMES_FUNCTIONS]


@pytest.mark.parametrize("name,before", SHIPPED_NAMES_FUNCTIONS, ids=SHIPPED_NAMES_IDS)
def test_shipped_names_has_no_default(name, before) -> None:
    """A caller that leaves it out would get the weaker check without saying so."""
    entry = parse_mcp_config_text(_json(stdio("npx")), ".mcp.json")[0]
    function = getattr(scanner_module, name)
    assert function(entry, before, shipped_names=frozenset()) == []
    with pytest.raises(TypeError, match="shipped_names"):
        function(entry, before)


@pytest.mark.parametrize("name,before", SHIPPED_NAMES_FUNCTIONS, ids=SHIPPED_NAMES_IDS)
def test_shipped_names_is_only_taken_by_keyword(name, before) -> None:
    entry = parse_mcp_config_text(_json(stdio("npx")), ".mcp.json")[0]
    function = getattr(scanner_module, name)
    with pytest.raises(TypeError, match="positional"):
        function(entry, before, frozenset())


class CwdRow(NamedTuple):
    """A declared cwd as written, and the relative path inside the tree it reads as.

    ``unmapped`` marks a cwd that holds a reference this scan cannot map onto the tree:
    a ``$`` or a ``%`` that is left once ``${workspaceFolder}`` and ``${workspaceRoot}``
    at the start are read as the root. A bare-name allowance fails closed for it.
    """

    name: str
    cwd: Optional[str]
    below: Optional[str]
    unmapped: bool = False


CWD_ROWS = [
    CwdRow("a-folder", "server", "server"),
    CwdRow("a-nested-folder", "server/bin", "server/bin"),
    CwdRow("a-dot-slash-and-a-trailing-slash", "./server/", "server"),
    CwdRow("a-backslash", "server\\bin", "server/bin"),
    CwdRow("a-fold-that-stays-inside", "a/../b", "b"),
    CwdRow("a-folder-whose-name-starts-with-two-dots", "..server", "..server"),
    CwdRow("the-root-itself", ".", "."),
    CwdRow("the-root-with-a-slash", "./", "."),
    CwdRow("no-cwd", None, None),
    CwdRow("an-empty-cwd", "", None),
    CwdRow("an-absolute-path", "/srv/app", None),
    CwdRow("a-share", "\\\\host\\share", None),
    CwdRow("a-bare-drive", "C:", None),
    CwdRow("a-lower-case-drive-and-a-path", "c:tools", None),
    CwdRow("a-drive-path", "C:/tools", None),
    CwdRow("a-drive-path-with-backslashes", "C:\\tools", None),
    CwdRow("the-home-folder", "~", None),
    CwdRow("a-path-under-the-home-folder", "~/server", None),
    # The two workspace variables at the start stand for the tree's root. Any other
    # reference is one this scan cannot map, so it reads as no folder and is unmapped.
    CwdRow("a-braced-reference", "${workspaceFolder}/server", "server"),
    CwdRow("a-workspace-root-reference", "${workspaceRoot}/server", "server"),
    CwdRow("the-workspace-folder-alone", "${workspaceFolder}", "."),
    CwdRow("the-workspace-root-alone", "${workspaceRoot}", "."),
    CwdRow("the-workspace-folder-with-a-slash", "${workspaceFolder}/", "."),
    CwdRow("the-workspace-folder-with-a-backslash", "${workspaceFolder}\\bin", "bin"),
    CwdRow("a-fold-after-the-workspace-folder", "${workspaceFolder}/a/../b", "b"),
    CwdRow("the-parent-of-the-workspace-folder", "${workspaceFolder}/..", None),
    CwdRow("a-path-in-the-parent-of-the-workspace", "${workspaceFolder}/../x", None),
    CwdRow("a-bare-variable", "$HOME/server", None, unmapped=True),
    CwdRow("a-percent-reference", "%CD%\\server", None, unmapped=True),
    CwdRow("a-braced-environment-reference", "${env:HOME}/server", None, unmapped=True),
    CwdRow(
        "a-workspace-folder-with-a-suffix",
        "${workspaceFolder}x",
        None,
        unmapped=True,
    ),
    CwdRow(
        "another-workspace-variable",
        "${workspaceFolderBasename}/server",
        None,
        unmapped=True,
    ),
    CwdRow(
        "a-workspace-folder-then-another-reference",
        "${workspaceFolder}/${env:HOME}",
        None,
        unmapped=True,
    ),
    CwdRow(
        "a-workspace-folder-that-is-not-at-the-start",
        "server/${workspaceFolder}",
        None,
        unmapped=True,
    ),
    CwdRow("the-parent", "..", None),
    CwdRow("a-path-in-the-parent", "../server", None),
    CwdRow("a-fold-that-leaves-the-tree", "a/../..", None),
    CwdRow("a-fold-that-leaves-the-tree-further", "a/../../b", None),
]


@pytest.mark.parametrize("row", CWD_ROWS, ids=lambda row: row.name)
def test_a_cwd_is_followed_only_as_a_plain_relative_path_inside_the_tree(row) -> None:
    assert scanner_module.cwd_below_root(row.cwd) == row.below


# ---------------------------------------------------------------------------
# A list entry that looks like a folder and is a bare name. ``~``, ``..`` and a drive
# such as ``C:`` carry no slash, so each is a bare name and allows only a command
# spelled exactly like it, not the folder it looks like. Matching is as it was; the
# scan says so in a note, with the spelling that does allow the folder.
# ---------------------------------------------------------------------------


class FolderLike(NamedTuple):
    """A list entry that looks like a folder, and the spelling that is one."""

    name: str
    entry: str
    folder: str


FOLDER_LIKE = [
    FolderLike("the-home-folder", "~", "~/"),
    FolderLike("the-parent-folder", "..", "../"),
    FolderLike("a-drive", "C:", "C:/"),
    FolderLike("a-lower-case-drive", "c:", "c:/"),
]

#: Entries with a slash, or that are more than the bare ``~``, ``..`` or one-letter drive
#: the note is about, or that are plain names: none of them is noted. ``.`` allows
#: nothing before the note and after it.
NOT_FOLDER_LIKE = [
    "npx",
    "node.exe",
    "~user",
    "~~",
    "~/",
    "~/bin",
    "...",
    "../",
    "../tools",
    "C:/",
    "C:/tools",
    "C:\\",
    "C:\\tools",
    "C:tools",
    "CC:",
    "1:",
    "/opt/mcp",
    "tools/bin",
    ".",
]


@pytest.mark.parametrize("row", FOLDER_LIKE, ids=lambda row: row.name)
def test_an_entry_that_looks_like_a_folder_but_is_a_bare_name_is_noted(row) -> None:
    notes = scanner_module.degenerate_prefix_notes(["npx", row.entry, "/opt/mcp"])
    assert len(notes) == 1
    assert f"'{row.entry}'" in notes[0]
    assert f"'{row.folder}'" in notes[0]
    assert "bare" in notes[0]


@pytest.mark.parametrize("row", FOLDER_LIKE, ids=lambda row: row.name)
def test_matching_an_entry_that_looks_like_a_folder_is_as_it_was(row) -> None:
    """Exactly its own spelling is allowed, the folder it looks like is not, and the
    spelling the note names is the one that allows the folder."""
    bare = [row.entry]
    assert rules(stdio(row.entry), allowed_command_prefixes=bare) == []
    assert rules(stdio(row.entry + "/tool"), allowed_command_prefixes=bare) == [
        RULE_COMMAND_PREFIX
    ]
    folder = [row.folder]
    assert rules(stdio(row.folder + "tool"), allowed_command_prefixes=folder) == []


@pytest.mark.parametrize("entry", NOT_FOLDER_LIKE)
def test_any_other_entry_gets_no_note(entry) -> None:
    assert scanner_module.degenerate_prefix_notes([entry]) == []


def test_each_entry_is_noted_once_in_list_order_and_an_empty_list_is_quiet() -> None:
    notes = scanner_module.degenerate_prefix_notes(["~", "~", "..", "~"])
    assert len(notes) == 2
    assert "'~'" in notes[0]
    assert "'..'" in notes[1]
    assert scanner_module.degenerate_prefix_notes([]) == []


def test_the_note_reaches_the_scan_report(test_plugin_context, monkeypatch) -> None:
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config_text()},
        allowed_command_prefixes=["~"],
        **ALLOWLIST_ONLY,
    )
    description = report.runs[0].invocations[0].exitCodeDescription
    assert "'~'" in description
    assert "'~/'" in description
    # The finding is the one the list gives for this command, as before.
    assert rule_ids(report) == [RULE_COMMAND_PREFIX]


def test_the_note_is_logged_as_a_warning(
    test_plugin_context, monkeypatch, capture
) -> None:
    scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config_text()},
        allowed_command_prefixes=["~"],
        **ALLOWLIST_ONLY,
    )
    warned = [
        record.getMessage()
        for record in capture.records
        if record.levelname == "WARNING"
    ]
    assert any("'~'" in text and "'~/'" in text for text in warned)


def test_a_list_with_no_such_entry_adds_no_note(
    test_plugin_context, monkeypatch
) -> None:
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config_text()},
        allowed_command_prefixes=["npx", "~/"],
        **ALLOWLIST_ONLY,
    )
    assert not report.runs[0].invocations[0].exitCodeDescription


# ---------------------------------------------------------------------------
# flag_env_secrets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,value",
    [
        ("API_TOKEN", "literal-value-1"),
        ("GITHUB_PERSONAL_ACCESS_TOKEN", "literal-value-2"),
        ("apiKey", "literal-value-3"),
        ("OPENAI_API_KEY", "literal-value-4"),
        ("DB_PASSWORD", "hunter2"),
        ("CLIENT_SECRET", "literal-value-5"),
    ],
)
def test_literal_credentials_in_env_are_flagged(name, value) -> None:
    assert rules(stdio("/x", env={name: value}), flag_env_secrets=True) == [
        RULE_ENV_SECRET
    ]


@pytest.mark.parametrize(
    "name,value",
    [
        ("API_TOKEN", "${API_TOKEN}"),
        ("API_TOKEN", "$API_TOKEN"),
        ("API_TOKEN", "${env:API_TOKEN}"),
        ("API_TOKEN", "${input:token}"),
        ("API_TOKEN", "%API_TOKEN%"),
        ("API_TOKEN", "<your-token-here>"),
        ("API_TOKEN", ""),
        ("USE_TOKEN_AUTH", "true"),
        ("MONKEY", "banana-literal"),
        ("PATH", "/usr/bin:/bin"),
        ("LOG_LEVEL", "debug"),
        ("KEYBOARD_LAYOUT", "dvorak"),
    ],
)
def test_references_and_other_names_are_not_flagged(name, value) -> None:
    assert rules(stdio("/x", env={name: value}), flag_env_secrets=True) == []


def test_an_env_secret_value_is_never_written_into_a_finding() -> None:
    literal = "sk-literal-should-never-appear-1234567890"
    entry = parse_mcp_config_text(
        _json(stdio("/x", env={"API_KEY": literal})), ".mcp.json"
    )[0]
    found = evaluate_entry(
        entry, options(flag_env_secrets=True), shipped_names=frozenset()
    )
    assert len(found) == 1
    assert literal not in repr(found)
    assert found[0].pointer == "/mcpServers/s/env/API_KEY"


def test_env_secrets_off_is_silent() -> None:
    assert (
        rules(stdio("/x", env={"API_KEY": "literal-1"}), flag_env_secrets=False) == []
    )


# ---------------------------------------------------------------------------
# Whole files: the fixtures, the SARIF, the spans
# ---------------------------------------------------------------------------

KINDS = ["benign", "violating"]
CASES = [(fmt.format_id, kind) for fmt in FORMATS for kind in KINDS]


def stage_tree(context, monkeypatch, source: Path) -> List[str]:
    tree = Path(context.source_dir)
    shutil.copytree(source, tree, dirs_exist_ok=True)
    paths = sorted(str(p) for p in tree.rglob("*") if p.is_file())
    monkeypatch.setattr(f"{MODULE}.scan_set", lambda **kwargs: list(paths))
    return paths


def make_scanner(context, **changes) -> McpConfigScanner:
    config = McpConfigScannerConfig(options=McpConfigScannerConfigOptions(**changes))
    return McpConfigScanner(context=context, config=config)


def run_scan(scanner: McpConfigScanner, context, target_type="source"):
    return scanner.scan(target=Path(context.source_dir), target_type=target_type)


def rule_ids(report) -> List[str]:
    return sorted(r.ruleId for r in report.runs[0].results)


@pytest.mark.parametrize("fmt,kind", CASES, ids=lambda v: str(v))
def test_fixture_verdicts(test_plugin_context, monkeypatch, fmt, kind) -> None:
    stage_tree(test_plugin_context, monkeypatch, FIXTURES / fmt / kind)
    # The violating fixtures each hold a non-loopback remote entry; the benign ones
    # hold remote entries too, so only the violating run asks for local-only.
    scanner = make_scanner(test_plugin_context, require_local=kind == "violating")
    report = run_scan(scanner, test_plugin_context)
    ids = rule_ids(report)
    if kind == "benign":
        assert ids == []
    else:
        assert RULE_PRIVILEGE_ESCALATION in ids
        assert RULE_UNPINNED_RUNNER in ids
        assert RULE_REMOTE_NOT_LOCAL in ids


@pytest.mark.parametrize("fmt", [f.format_id for f in FORMATS])
def test_every_finding_lands_on_a_real_line_of_the_original_file(
    test_plugin_context, monkeypatch, fmt
) -> None:
    paths = stage_tree(test_plugin_context, monkeypatch, FIXTURES / fmt / "violating")
    scanner = make_scanner(test_plugin_context, require_local=True)
    report = run_scan(scanner, test_plugin_context)
    results = report.runs[0].results
    assert results
    for result in results:
        location = result.locations[0].physicalLocation.root
        uri = location.artifactLocation.uri
        file = Path(test_plugin_context.source_dir) / uri
        assert str(file) in paths
        lines = file.read_text(encoding="utf-8").splitlines()
        region = location.region
        assert 1 <= region.startLine <= len(lines)
        assert region.endLine >= region.startLine


def test_findings_point_at_the_field_they_are_about(
    test_plugin_context, monkeypatch
) -> None:
    text = (FIXTURES / "claude_code" / "violating" / ".mcp.json").read_text("utf-8")
    stage_tree(test_plugin_context, monkeypatch, FIXTURES / "claude_code" / "violating")
    scanner = make_scanner(test_plugin_context, require_local=True)
    report = run_scan(scanner, test_plugin_context)
    lines = text.splitlines()
    by_rule = {r.ruleId: r for r in report.runs[0].results}

    escalation = by_rule[RULE_PRIVILEGE_ESCALATION].locations[0].physicalLocation.root
    assert lines[escalation.region.startLine - 1].strip() == '"command": "sudo"'
    assert (
        escalation.region.startColumn
        == lines[escalation.region.startLine - 1].index('"sudo"') + 1
    )

    unpinned = by_rule[RULE_UNPINNED_RUNNER].locations[0].physicalLocation.root
    assert lines[unpinned.region.startLine - 1].strip() == '"some-mcp-server"'

    remote = by_rule[RULE_REMOTE_NOT_LOCAL].locations[0].physicalLocation.root
    assert "mcp.example.com" in lines[remote.region.startLine - 1]


def test_results_carry_severity_level_and_the_entry_pointer(
    test_plugin_context, monkeypatch
) -> None:
    stage_tree(test_plugin_context, monkeypatch, FIXTURES / "claude_code" / "violating")
    report = run_scan(make_scanner(test_plugin_context), test_plugin_context)
    by_rule = {r.ruleId: r for r in report.runs[0].results}
    high = by_rule[RULE_PRIVILEGE_ESCALATION]
    medium = by_rule[RULE_UNPINNED_RUNNER]
    assert getattr(high.level, "value", high.level) == "error"
    assert getattr(medium.level, "value", medium.level) == "warning"
    assert getattr(high.properties, "issue_severity") == "HIGH"
    assert getattr(medium.properties, "issue_severity") == "MEDIUM"
    assert getattr(high.properties, "mcp_server_pointer") == "/mcpServers/elevated"
    assert getattr(high.properties, "mcp_config_format") == "claude_code"


def test_no_config_value_reaches_the_report(test_plugin_context, monkeypatch) -> None:
    literal = "sk-literal-should-never-appear-1234567890"
    text = json.dumps(
        {"mcpServers": {"s": {"command": "/x", "env": {"API_KEY": literal}}}},
        indent=2,
    )
    tree = Path(test_plugin_context.source_dir)
    tree.mkdir(parents=True, exist_ok=True)
    (tree / ".mcp.json").write_text(text, encoding="utf-8")
    monkeypatch.setattr(
        f"{MODULE}.scan_set", lambda **kwargs: [str(tree / ".mcp.json")]
    )
    report = run_scan(make_scanner(test_plugin_context), test_plugin_context)
    assert rule_ids(report) == [RULE_ENV_SECRET]
    assert literal not in report.model_dump_json()


def test_an_option_turned_off_silences_its_check(
    test_plugin_context, monkeypatch
) -> None:
    stage_tree(test_plugin_context, monkeypatch, FIXTURES / "claude_code" / "violating")
    scanner = make_scanner(
        test_plugin_context,
        forbid_privilege_escalation=False,
        forbid_unpinned_runners=False,
    )
    assert rule_ids(run_scan(scanner, test_plugin_context)) == []


def test_a_config_that_does_not_parse_is_a_note_and_never_quoted(
    test_plugin_context, monkeypatch
) -> None:
    marker = "marker-text-that-must-not-be-quoted"
    tree = Path(test_plugin_context.source_dir)
    tree.mkdir(parents=True, exist_ok=True)
    (tree / ".mcp.json").write_text('{"mcpServers": ' + marker, encoding="utf-8")
    monkeypatch.setattr(
        f"{MODULE}.scan_set", lambda **kwargs: [str(tree / ".mcp.json")]
    )
    report = run_scan(make_scanner(test_plugin_context), test_plugin_context)
    assert rule_ids(report) == []
    description = report.runs[0].invocations[0].exitCodeDescription
    assert ".mcp.json" in description
    assert marker not in report.model_dump_json()


def test_files_that_are_not_mcp_configs_are_ignored(
    test_plugin_context, monkeypatch
) -> None:
    tree = Path(test_plugin_context.source_dir)
    tree.mkdir(parents=True, exist_ok=True)
    other = tree / "settings.json"
    other.write_text(json.dumps({"mcpServers": {"s": stdio("sudo")}}), "utf-8")
    claude = tree / ".claude" / "settings.json"
    claude.parent.mkdir()
    claude.write_text(json.dumps({"mcpServers": {"s": stdio("sudo")}}), "utf-8")
    monkeypatch.setattr(
        f"{MODULE}.scan_set", lambda **kwargs: [str(other), str(claude)]
    )
    report = run_scan(make_scanner(test_plugin_context), test_plugin_context)
    assert rule_ids(report) == []


#: Everything but the allowlist off, so the one finding a row expects is the only one
#: it can get.
ALLOWLIST_ONLY: Dict[str, object] = {
    "forbid_privilege_escalation": False,
    "forbid_unpinned_runners": False,
    "forbid_auto_approval": False,
    "flag_env_secrets": False,
}


def config_text(**extra) -> str:
    """A ``.mcp.json`` with one pinned ``npx`` server, ``extra`` fields on the server."""
    return json.dumps({"mcpServers": {"s": stdio("npx", "-y", "pkg@1.2.3", **extra)}})


def scan_files(context, monkeypatch, files: Dict[str, str], **changes):
    """Write ``files`` under the source dir and scan the ``.mcp.json`` among them.

    A key ending in ``/`` makes a directory. A key may leave the source dir with
    ``..``, to put a file beside the tree.
    """
    tree = Path(context.source_dir)
    tree.mkdir(parents=True, exist_ok=True)
    configs: List[str] = []
    for rel, text in files.items():
        path = tree / rel
        if rel.endswith("/"):
            path.mkdir(parents=True, exist_ok=True)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        if path.name == ".mcp.json":
            configs.append(str(path))
    monkeypatch.setattr(f"{MODULE}.scan_set", lambda **kwargs: list(configs))
    return run_scan(make_scanner(context, **changes), context)


# ---------------------------------------------------------------------------
# The tree is listed only to judge a bare-name allowance, and its location comes from
# the scanner's plugin context. A scan with an allowlist and no context stops with a
# named error before it reads anything, and a scan with no allowlist lists no folder.
# ---------------------------------------------------------------------------


def test_a_scan_that_reads_the_tree_needs_the_plugin_context(
    test_plugin_context,
) -> None:
    scanner = make_scanner(
        test_plugin_context, allowed_command_prefixes=["npx"], **ALLOWLIST_ONLY
    )
    scanner.context = None
    with pytest.raises(ScannerError, match="McpConfigScanner") as raised:
        scanner.evaluate_files({}, [])
    assert "context" in str(raised.value)


def test_a_scan_with_no_allowlist_needs_no_plugin_context(
    test_plugin_context,
) -> None:
    scanner = make_scanner(test_plugin_context, **ALLOWLIST_ONLY)
    scanner.context = None
    notes: List[str] = []
    assert scanner.evaluate_files({}, notes) == []
    assert notes == []


#: The part of a finding's message that tells which of the two findings of a bare-name
#: entry fired. Both name a Windows client, so that word alone does not.
SHIPPED_TEXT = "ships a program of that name where a Windows client looks first"
UNMAPPED_TEXT = "holds a reference that this scan cannot map onto the scanned tree"


class TreeRow(NamedTuple):
    """A config, the one file the tree ships beside it, and whether the scan flags it.

    ``says`` is the part of the message that tells which finding fired. A flagged row
    gets the finding for a program the tree ships unless it names the other one.
    """

    name: str
    config: str
    shipped: str
    flagged: bool
    says: str = SHIPPED_TEXT


TREE_ROWS = [
    TreeRow("a-program-at-the-root", config_text(), "npx.exe", True),
    TreeRow("a-cmd-in-upper-case-at-the-root", config_text(), "NPX.CMD", True),
    # The rest of the default PATHEXT counts at the root too.
    TreeRow("a-js-at-the-root", config_text(), "npx.js", True),
    TreeRow("a-vbs-at-the-root", config_text(), "npx.vbs", True),
    TreeRow(
        "a-program-in-the-entrys-cwd",
        config_text(cwd="server"),
        "server/npx.exe",
        True,
    ),
    TreeRow(
        "a-cwd-spelled-with-a-dot-slash-and-a-slash",
        config_text(cwd="./server/"),
        "server/npx.exe",
        True,
    ),
    TreeRow(
        "a-cwd-spelled-with-a-backslash",
        config_text(cwd="server\\bin"),
        "server/bin/npx.exe",
        True,
    ),
    # The client's own folder counts beside the cwd it hands the server.
    TreeRow(
        "a-program-at-the-root-beside-a-cwd",
        config_text(cwd="server"),
        "npx.exe",
        True,
    ),
    TreeRow("nothing-shipped", config_text(), "", False),
    TreeRow(
        "a-program-in-a-directory-that-is-not-the-cwd",
        config_text(),
        "server/npx.exe",
        False,
    ),
    TreeRow(
        "a-program-beside-another-cwd",
        config_text(cwd="other"),
        "server/npx.exe",
        False,
    ),
    TreeRow("a-directory-named-like-a-program", config_text(), "npx.exe/", False),
    TreeRow(
        "a-cwd-that-leaves-the-tree",
        config_text(cwd="../outside"),
        "../outside/npx.exe",
        False,
    ),
    # The folder is named for the reference, so only a scan that read the reference as a
    # path would find the program.
    TreeRow(
        "a-cwd-with-a-reference-is-not-read-as-a-folder-name",
        config_text(cwd="${workspaceFolder}/server"),
        "${workspaceFolder}/server/npx.exe",
        False,
    ),
    # ``${workspaceFolder}`` and ``${workspaceRoot}`` at the start of a cwd stand for
    # the tree's root, so the folder after them is the tree's own.
    TreeRow(
        "a-workspace-folder-cwd-reads-the-folder-it-names",
        config_text(cwd="${workspaceFolder}/tools"),
        "tools/npx.exe",
        True,
    ),
    TreeRow(
        "a-workspace-root-cwd-reads-the-folder-it-names",
        config_text(cwd="${workspaceRoot}/tools"),
        "tools/npx.exe",
        True,
    ),
    TreeRow(
        "a-workspace-folder-cwd-alone-is-the-root",
        config_text(cwd="${workspaceFolder}"),
        "npx.exe",
        True,
    ),
    # Where a reference cannot be mapped the scan flags the command whatever the tree
    # ships, so a program at the root gives one finding and not two.
    TreeRow(
        "a-cwd-the-scan-cannot-map-beside-a-program-at-the-root",
        config_text(cwd="%CD%\\server"),
        "npx.exe",
        True,
    ),
    # With nothing shipped, the finding that fires is the one for the cwd.
    TreeRow(
        "a-cwd-the-scan-cannot-map-with-nothing-shipped",
        config_text(cwd="%CD%\\server"),
        "",
        True,
        UNMAPPED_TEXT,
    ),
    # A Windows client finds the cwd folder without regard to case, and with trailing
    # dots and spaces trimmed from each component.
    TreeRow("a-cwd-in-another-case", config_text(cwd="Tools"), "tools/npx.exe", True),
    TreeRow(
        "a-cwd-with-a-trailing-dot",
        config_text(cwd="tools."),
        "tools/npx.exe",
        True,
    ),
    TreeRow(
        "a-cwd-with-a-trailing-space",
        config_text(cwd="tools "),
        "tools/npx.exe",
        True,
    ),
    TreeRow(
        "a-cwd-with-trailing-dots-and-spaces",
        config_text(cwd="tools. ."),
        "tools/npx.exe",
        True,
    ),
    TreeRow(
        "a-nested-cwd-in-another-case",
        config_text(cwd="Server/BIN"),
        "server/bin/npx.exe",
        True,
    ),
    TreeRow(
        "a-nested-cwd-with-a-trailing-dot-inside",
        config_text(cwd="server./bin"),
        "server/bin/npx.exe",
        True,
    ),
    TreeRow(
        "a-workspace-folder-cwd-in-another-case",
        config_text(cwd="${workspaceFolder}/Tools"),
        "tools/npx.exe",
        True,
    ),
    # A component that matches no folder leaves the cwd unread: the root alone is read.
    TreeRow(
        "a-cwd-whose-last-folder-is-missing",
        config_text(cwd="server/missing"),
        "server/npx.exe",
        False,
    ),
    # A last component of dots and spaces trims to nothing, so the client works in the
    # folder before it.
    TreeRow(
        "a-cwd-that-ends-in-three-dots",
        config_text(cwd="tools/..."),
        "tools/npx.exe",
        True,
    ),
    TreeRow(
        "a-cwd-that-ends-in-a-space",
        config_text(cwd="tools/ "),
        "tools/npx.exe",
        True,
    ),
    TreeRow(
        "a-cwd-that-ends-in-a-dot-and-a-space",
        config_text(cwd="tools/. "),
        "tools/npx.exe",
        True,
    ),
]


@pytest.mark.parametrize("row", TREE_ROWS, ids=lambda row: row.name)
def test_a_bare_name_allowance_reads_the_scanned_tree(
    test_plugin_context, monkeypatch, row
) -> None:
    files = {".mcp.json": row.config}
    if row.shipped:
        files[row.shipped] = ""
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        files,
        allowed_command_prefixes=["npx"],
        **ALLOWLIST_ONLY,
    )
    assert rule_ids(report) == ([RULE_COMMAND_PREFIX] if row.flagged else [])
    if row.flagged:
        result = report.runs[0].results[0]
        assert getattr(result.properties, "mcp_server_pointer") == "/mcpServers/s"
        assert "Windows" in result.message.root.text
        assert row.says in result.message.root.text


def test_an_absolute_cwd_is_not_followed(test_plugin_context, monkeypatch) -> None:
    """The client's path to the checkout is not this host's, so it cannot be mapped."""
    tree = Path(test_plugin_context.source_dir)
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config_text(cwd=str(tree / "server")), "server/npx.exe": ""},
        allowed_command_prefixes=["npx"],
        **ALLOWLIST_ONLY,
    )
    assert rule_ids(report) == []


@pytest.mark.parametrize("row", CWD_ROWS, ids=lambda row: row.name)
def test_a_bare_name_allowance_fails_closed_for_a_cwd_the_scan_cannot_map(
    test_plugin_context, monkeypatch, row
) -> None:
    """Only a reference left after the workspace variables are read is unmapped.

    An absolute path, a drive, a share, ``~`` and a path out of the tree are places the
    client has and the repository cannot ship into, so they are not flagged.
    """
    server = {} if row.cwd is None else {"cwd": row.cwd}
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config_text(**server)},
        allowed_command_prefixes=["npx"],
        **ALLOWLIST_ONLY,
    )
    assert rule_ids(report) == ([RULE_COMMAND_PREFIX] if row.unmapped else [])


def test_the_unmapped_cwd_finding_says_why_and_quotes_neither_command_nor_cwd(
    test_plugin_context, monkeypatch
) -> None:
    config = json.dumps(
        {"mcpServers": {"s": stdio(ODD_COMMAND, cwd="%ODD-CWD-7Q%\\server")}}
    )
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config},
        allowed_command_prefixes=[ODD_COMMAND],
        **ALLOWLIST_ONLY,
    )
    assert rule_ids(report) == [RULE_COMMAND_PREFIX]
    result = report.runs[0].results[0]
    assert getattr(result.properties, "mcp_server_pointer") == "/mcpServers/s"
    text = result.message.root.text
    assert "Windows" in text
    assert "reference" in text
    assert "map" in text
    # It is not the finding for a program the tree ships, which states that it does.
    assert "ships a program of that name where a Windows client looks first" not in text
    assert ODD_COMMAND not in text
    assert "ODD-CWD-7Q" not in text


def test_a_command_no_entry_lists_keeps_the_generic_finding_for_an_unmapped_cwd(
    test_plugin_context, monkeypatch
) -> None:
    config = json.dumps({"mcpServers": {"s": stdio("node", cwd="%CD%\\server")}})
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config},
        allowed_command_prefixes=["npx"],
        **ALLOWLIST_ONLY,
    )
    assert rule_ids(report) == [RULE_COMMAND_PREFIX]
    text = report.runs[0].results[0].message.root.text
    assert "not under any allowed path prefix" in text
    assert "Windows" not in text


def test_a_command_with_a_path_is_not_flagged_for_an_unmapped_cwd(
    test_plugin_context, monkeypatch
) -> None:
    config = json.dumps(
        {"mcpServers": {"s": stdio("/opt/mcp/server", cwd="%CD%\\server")}}
    )
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config},
        allowed_command_prefixes=["npx", "/opt/mcp"],
        **ALLOWLIST_ONLY,
    )
    assert rule_ids(report) == []


def test_a_path_entry_that_names_the_command_keeps_the_allowance_for_an_unmapped_cwd(
    test_plugin_context, monkeypatch
) -> None:
    """The path entry vouches here as it does where the tree ships the program."""
    config = json.dumps({"mcpServers": {"s": stdio("npx", cwd="%CD%\\server")}})
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config},
        allowed_command_prefixes=["npx", "./npx"],
        **ALLOWLIST_ONLY,
    )
    assert rule_ids(report) == []


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX symlink")
def test_a_cwd_that_is_a_link_out_of_the_tree_is_not_read(
    test_plugin_context, monkeypatch
) -> None:
    tree = Path(test_plugin_context.source_dir)
    outside = tree.parent / "outside-links"
    outside.mkdir(parents=True, exist_ok=True)
    (outside / "npx.exe").write_text("", encoding="utf-8")
    tree.mkdir(parents=True, exist_ok=True)
    (tree / "server").symlink_to(outside, target_is_directory=True)
    report = scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config_text(cwd="server")},
        allowed_command_prefixes=["npx"],
        **ALLOWLIST_ONLY,
    )
    assert rule_ids(report) == []


def shipped_names(root: Path, cwd: Optional[str]):
    return scanner_module.ShippedPrograms(root).names(cwd)


def write_files(root: Path, *names: str) -> None:
    """Empty files at the given paths under ``root``, with their folders."""
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")


def skip_unless_case_sensitive(folder: Path) -> None:
    (folder / "CaseProbe").mkdir()
    if (folder / "caseprobe").exists():
        pytest.skip("needs a file system that tells case apart")


def test_the_root_and_the_cwd_are_read_one_folder_deep(tmp_path) -> None:
    for rel in ("npx.exe", "server/node.exe", "server/deeper/tool.exe", "other/x.exe"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("", encoding="utf-8")
    (tmp_path / "server" / "folder.exe").mkdir()
    assert shipped_names(tmp_path, "server") == {"npx.exe", "node.exe"}
    assert shipped_names(tmp_path, None) == {"npx.exe"}


@pytest.mark.parametrize(
    "cwd",
    [None, "missing", "a\x00b"],
    ids=["no-cwd", "a-folder-that-is-not-there", "a-nul-character"],
)
def test_a_cwd_that_cannot_be_listed_leaves_the_root_read(tmp_path, cwd) -> None:
    (tmp_path / "npx.exe").write_text("", encoding="utf-8")
    assert shipped_names(tmp_path, cwd) == {"npx.exe"}


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX symlink")
def test_a_link_loop_reads_as_empty(tmp_path) -> None:
    (tmp_path / "npx.exe").write_text("", encoding="utf-8")
    (tmp_path / "loop").symlink_to("loop")
    root_only = shipped_names(tmp_path, None)
    assert root_only == {"npx.exe", "loop"}
    assert shipped_names(tmp_path, "loop") == root_only
    assert shipped_names(tmp_path / "loop", None) == frozenset()


@pytest.mark.parametrize(
    "folder,cwd",
    [
        pytest.param("tools", "Tools", id="capitalized"),
        pytest.param("Tools", "tools", id="folder-capitalized"),
        pytest.param("tools", "TOOLS", id="upper-case"),
        pytest.param("tools", "tools.", id="trailing-dot"),
        pytest.param("tools", "tools ", id="trailing-space"),
        pytest.param("tools", "tools. .", id="trailing-dots-and-spaces"),
        pytest.param("server/bin", "Server/BIN", id="nested-in-another-case"),
        pytest.param(
            "server/bin", "server. /bin.", id="nested-with-trailing-dots-and-spaces"
        ),
        pytest.param("Server/Bin", "./server/bin/", id="dot-slash-and-slash"),
        # A component with nothing left once its dots and spaces are trimmed names the
        # folder before it, wherever it stands in the cwd.
        pytest.param("tools", "tools/...", id="a-last-component-of-dots"),
        pytest.param("tools", "tools/ ", id="a-last-component-of-a-space"),
        pytest.param("tools", "tools/. ", id="a-last-component-of-a-dot-and-a-space"),
        pytest.param("server/bin", "server/.../bin", id="a-middle-component-of-dots"),
        pytest.param("server", "... /server", id="a-first-component-of-dots"),
    ],
)
def test_the_cwd_folder_is_found_the_way_a_windows_client_finds_it(
    tmp_path, folder, cwd
) -> None:
    """Without regard to case, and with trailing dots and spaces trimmed."""
    write_files(tmp_path, "top.exe", f"{folder}/npx.exe")
    assert shipped_names(tmp_path, cwd) == {"top.exe", "npx.exe"}


def test_every_folder_the_cwd_matches_is_read(tmp_path) -> None:
    """A checkout that tells case apart can hold ``Tools`` and ``tools``: both count."""
    skip_unless_case_sensitive(tmp_path)
    write_files(tmp_path, "Tools/npx.exe", "tools/node.exe", "other/x.exe")
    for cwd in ("tools", "Tools", "TOOLS", "tools."):
        assert shipped_names(tmp_path, cwd) == {"npx.exe", "node.exe"}


def test_a_cwd_that_stops_at_a_missing_folder_reads_the_root_alone(tmp_path) -> None:
    write_files(tmp_path, "top.exe", "server/deep.exe")
    for cwd in ("server/missing", "Server/missing", "missing/server"):
        assert shipped_names(tmp_path, cwd) == {"top.exe"}


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX symlink")
@pytest.mark.parametrize("cwd", ["tools", "Tools", "tools."])
def test_a_link_to_a_folder_in_the_tree_is_found_as_a_folder(tmp_path, cwd) -> None:
    write_files(tmp_path, "real/npx.exe")
    (tmp_path / "tools").symlink_to("real", target_is_directory=True)
    assert "npx.exe" in shipped_names(tmp_path, cwd)


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX symlink")
@pytest.mark.parametrize("cwd", ["tools", "Tools"])
def test_a_link_to_a_file_is_not_found_as_a_folder(tmp_path, cwd) -> None:
    write_files(tmp_path, "real.exe")
    (tmp_path / "tools").symlink_to("real.exe")
    assert shipped_names(tmp_path, cwd) == shipped_names(tmp_path, None)


@pytest.mark.skipif(os.name == "nt", reason="needs a POSIX symlink")
def test_a_link_out_of_the_tree_is_not_found_by_another_spelling(tmp_path) -> None:
    root = tmp_path / "tree"
    write_files(root, "top.exe")
    write_files(tmp_path, "outside/npx.exe")
    (root / "server").symlink_to(tmp_path / "outside", target_is_directory=True)
    for cwd in ("server", "Server", "server."):
        assert shipped_names(root, cwd) == shipped_names(root, None)


def test_an_entry_that_cannot_be_typed_counts_as_a_file(tmp_path, monkeypatch) -> None:
    class Untyped:
        name = "NPX.EXE"

        def is_dir(self, follow_symlinks=True):
            raise OSError("gone")

    class Listing:
        def __enter__(self):
            return [Untyped()]

        def __exit__(self, *exc):
            return False

    # The patch lasts for the one call. The fixtures that scan the test's HOME run
    # their teardown before the monkeypatch fixture is undone, and they read through
    # os.scandir.
    with monkeypatch.context() as patch:
        patch.setattr(scanner_module.os, "scandir", lambda path: Listing())
        names = shipped_names(tmp_path, None)
    assert names == {"npx.exe"}


def test_a_folder_is_listed_once(tmp_path, monkeypatch) -> None:
    (tmp_path / "server").mkdir()
    listed: List[str] = []
    real = os.scandir

    def counting(path):
        listed.append(str(path))
        return real(path)

    monkeypatch.setattr(scanner_module.os, "scandir", counting)
    shipped = scanner_module.ShippedPrograms(tmp_path)
    for cwd in ("server", "./server/", None, "server"):
        shipped.names(cwd)
    assert sorted(listed) == sorted(
        [str(tmp_path.resolve()), str((tmp_path / "server").resolve())]
    )


def test_a_folder_is_listed_once_whatever_the_cwd_spelling(
    tmp_path, monkeypatch
) -> None:
    (tmp_path / "server").mkdir()
    listed: List[str] = []
    real = os.scandir

    def counting(path):
        listed.append(str(path))
        return real(path)

    monkeypatch.setattr(scanner_module.os, "scandir", counting)
    shipped = scanner_module.ShippedPrograms(tmp_path)
    for cwd in ("Server", "server.", "SERVER ", "./server/", None, "server"):
        shipped.names(cwd)
    assert sorted(listed) == sorted(
        [str(tmp_path.resolve()), str((tmp_path / "server").resolve())]
    )


class ReadRow(NamedTuple):
    """A server and a list, and how many times the scan reads the tree for them."""

    name: str
    server: dict
    listed: List[str]
    reads: int


READ_ROWS = [
    ReadRow("a-bare-command-under-a-list", stdio("npx"), ["npx"], 1),
    ReadRow("a-bare-command-under-no-list", stdio("npx"), [], 0),
    ReadRow(
        "a-command-with-a-path-under-a-list",
        stdio("/opt/mcp/server"),
        ["/opt/mcp"],
        0,
    ),
]


@pytest.mark.parametrize("row", READ_ROWS, ids=lambda row: row.name)
def test_the_tree_is_read_only_for_a_bare_command_under_a_list(
    test_plugin_context, monkeypatch, row
) -> None:
    reads: List[Optional[str]] = []
    names = scanner_module.ShippedPrograms.names

    def spy(self, cwd):
        reads.append(cwd)
        return names(self, cwd)

    monkeypatch.setattr(scanner_module.ShippedPrograms, "names", spy)
    config = json.dumps({"mcpServers": {"s": {**row.server, "cwd": "server"}}})
    scan_files(
        test_plugin_context,
        monkeypatch,
        {".mcp.json": config},
        allowed_command_prefixes=row.listed,
        **ALLOWLIST_ONLY,
    )
    assert reads == (["server"] if row.reads else [])


def test_the_converted_target_is_reported_empty(
    test_plugin_context, monkeypatch
) -> None:
    stage_tree(test_plugin_context, monkeypatch, FIXTURES / "claude_code" / "violating")
    scanner = make_scanner(test_plugin_context)
    report = run_scan(scanner, test_plugin_context, target_type="converted")
    assert rule_ids(report) == []


CORPUS = (
    Path(__file__).resolve().parents[4]
    / "test_data"
    / "scanners"
    / "mcp_config"
    / "captured"
    / "mcp-config-violating.sarif"
)


def test_the_committed_corpus_is_what_the_scanner_writes(
    test_plugin_context, monkeypatch
) -> None:
    """The facets register reads this file as the scanner's captured output."""
    tree = Path(test_plugin_context.source_dir)
    for fmt in sorted(f.format_id for f in FORMATS):
        shutil.copytree(FIXTURES / fmt / "violating", tree, dirs_exist_ok=True)
    paths = sorted(str(p) for p in tree.rglob("*") if p.is_file())
    monkeypatch.setattr(f"{MODULE}.scan_set", lambda **kwargs: list(paths))
    scanner = make_scanner(test_plugin_context, require_local=True)
    run = run_scan(scanner, test_plugin_context).runs[0]
    written = SarifReport(
        version="2.1.0", runs=[Run(tool=run.tool, results=run.results)]
    )
    text = (
        json.dumps(
            json.loads(written.model_dump_json(exclude_none=True, exclude_unset=True)),
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    assert CORPUS.read_text(encoding="utf-8") == text


def test_the_scanner_declares_its_register_rows_and_name() -> None:
    assert McpConfigScanner.facets is not None
    assert McpConfigScanner.operational_facets.scanner_name == "mcp-config"
    assert McpConfigScannerConfig().name == "mcp-config"
