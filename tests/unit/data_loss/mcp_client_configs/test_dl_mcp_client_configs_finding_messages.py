"""A policy finding names the server by the key its config file wrote.

The key can hold a control character or an ANSI escape sequence, and a finding's
message goes into a SARIF result that report viewers render. Every message that names
a server shows the name on one line with each control character written as an escape,
as the log shows a note, and the servers beside it are reported as they were.
"""

import pytest

from automated_security_helper.plugin_modules.ash_builtin.scanners.mcp_config_scanner import (
    RULE_AUTO_APPROVAL,
    RULE_COMMAND_PREFIX,
    RULE_ENV_SECRET,
    RULE_PRIVILEGE_ESCALATION,
    RULE_REMOTE_NOT_LOCAL,
    RULE_REMOTE_URL_INSECURE,
    RULE_REMOTE_URL_PREFIX,
    RULE_UNPINNED_RUNNER,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, json_text
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.mcp_client_configs.dl_mcp_world import (
    SERVERS,
    plugin_context,
    run_scanner,
    write_config,
)
from tests.utils.process_guard import refuse_process_starts

pytestmark = pytest.mark.unit

BELL = chr(7)
ESCAPE = chr(27)
ORDINARY = "notes"
# A server name that holds a control character and an ANSI escape sequence: the bell,
# then the sequence that turns the text red. A report is read in viewers that act on
# both, so neither may be written into it as it is.
NAME = ORDINARY + BELL + ESCAPE + "[31m"
# The same name as a message shows it: each control character as its escape, which is
# text (a backslash, an x and two hex digits) and no control.
SHOWN_NAME = ORDINARY + chr(92) + "x07" + chr(92) + "x1b[31m"

# The planted value rides in an environment entry whose name says nothing about a
# credential, so no finding is about it and none may quote it.
PLANTED = {"DL_NOTE": CANARY}
# Each message that names a server, one case per place the scanner writes one: the file
# the server is read from, the server under test, the scanner options that make the
# scanner check it, and the rules it is found under.
CASES = {
    "privilege-command": (
        ".mcp.json",
        {"command": "sudo", "args": ["-n", "true"], "env": PLANTED},
        {},
        {RULE_PRIVILEGE_ESCALATION},
    ),
    "privilege-argument": (
        ".mcp.json",
        {"command": "bash", "args": ["-c", "sudo true " + CANARY], "env": PLANTED},
        {},
        {RULE_PRIVILEGE_ESCALATION},
    ),
    "unpinned-runner": (
        ".mcp.json",
        {"command": "npx", "args": ["-y", "dl-package", CANARY], "env": PLANTED},
        {},
        {RULE_UNPINNED_RUNNER},
    ),
    "auto-approval": (
        ".kiro/settings/mcp.json",
        {
            "command": "tool-runner",
            "autoApprove": ["dl-tool-" + CANARY],
            "env": PLANTED,
        },
        {},
        {RULE_AUTO_APPROVAL},
    ),
    "remote-not-local": (
        ".mcp.json",
        {"url": "https://example.test/" + CANARY, "env": PLANTED},
        {"require_local": True},
        {RULE_REMOTE_NOT_LOCAL},
    ),
    "url-prefix": (
        ".mcp.json",
        {"url": "https://example.test/" + CANARY, "env": PLANTED},
        {"remote_url_prefixes": ["https://allowed.example.test"]},
        {RULE_REMOTE_URL_PREFIX},
    ),
    "url-insecure": (
        ".mcp.json",
        {"url": "http://example.test/" + CANARY, "env": PLANTED},
        {"remote_url_prefixes": ["https://allowed.example.test"]},
        {RULE_REMOTE_URL_PREFIX, RULE_REMOTE_URL_INSECURE},
    ),
    "command-prefix": (
        ".mcp.json",
        {"command": "/usr/local/bin/tool-" + CANARY, "env": PLANTED},
        {"allowed_command_prefixes": ["/opt/dl-allowed"]},
        {RULE_COMMAND_PREFIX},
    ),
    "env-secret": (
        ".mcp.json",
        {"command": "tool-runner", "env": {"API_TOKEN": "literal-" + CANARY}},
        {},
        {RULE_ENV_SECRET},
    ),
}


def _document(name, body):
    """The fixture's other servers with *body* written under *name* between them."""
    return {
        "mcpServers": {
            "files": SERVERS["files"],
            name: body,
            "search": SERVERS["search"],
        }
    }


def _findings(report):
    """(server pointer, rule id, message) of every result, in the report's order."""
    return [
        (
            getattr(result.properties, "mcp_server_pointer", None),
            result.ruleId,
            result.message.root.text,
        )
        for result in report.runs[0].results
    ]


def _messages_at(found, pointer):
    """Rule id -> message of the findings at *pointer*."""
    return {rule: text for at, rule, text in found if at == pointer}


def _beside(found, pointer):
    """The findings of every server but the one at *pointer*."""
    return [item for item in found if item[0] != pointer]


def test_control_a_name_with_no_control_character_reads_as_written(
    tmp_path, monkeypatch, capture
):
    context = plugin_context(tmp_path, monkeypatch)
    path = write_config(context, json_text({"mcpServers": SERVERS}))
    _, report = run_scanner(context, monkeypatch, [path])

    found = _findings(report)
    assert [(pointer, rule) for pointer, rule, _ in found] == [
        (f"/mcpServers/{name}", RULE_UNPINNED_RUNNER) for name in SERVERS
    ]
    for name, (_, _, text) in zip(SERVERS, found):
        assert text == (
            f"MCP server '{name}' starts '{name}-server' through 'npx' with no "
            "exact version, so each launch can run different code. Pin it, for "
            "example 'name@1.2.3'."
        )
    assert_no_ash_warning(capture)


@pytest.mark.parametrize("case", list(CASES), ids=list(CASES))
def test_a_finding_shows_the_server_name_on_one_line_with_its_controls_written_out(
    case, tmp_path, monkeypatch, capture
):
    file_name, body, options, rules = CASES[case]
    control_context = plugin_context(tmp_path / "control", monkeypatch)
    control_path = write_config(
        control_context, json_text(_document(ORDINARY, body)), file_name
    )
    _, control_report = run_scanner(
        control_context, monkeypatch, [control_path], **options
    )
    control = _findings(control_report)
    own_control = _messages_at(control, f"/mcpServers/{ORDINARY}")
    # The control finds what the case is about, under the name as it is written.
    assert set(own_control) == rules
    for text in own_control.values():
        assert text.startswith(f"MCP server '{ORDINARY}' ")
    assert_no_ash_warning(capture)

    context = plugin_context(tmp_path / "mutated", monkeypatch)
    path = write_config(context, json_text(_document(NAME, body)), file_name)
    started = refuse_process_starts(monkeypatch)
    _, report = run_scanner(context, monkeypatch, [path], **options)

    assert started == []
    found = _findings(report)
    pointer = f"/mcpServers/{NAME}"
    # The same rules are found for the server, and each message is the control's with
    # the name shown, nothing else changed.
    assert _messages_at(found, pointer) == {
        rule: text.replace(f"'{ORDINARY}'", f"'{SHOWN_NAME}'", 1)
        for rule, text in own_control.items()
    }
    # Neither the bell nor the escape character reaches any message as it is.
    for _, _, text in found:
        assert BELL not in text
        assert ESCAPE not in text
    # The servers beside it are found and worded as in the control.
    assert _beside(found, pointer) == _beside(control, f"/mcpServers/{ORDINARY}")
    assert_not_echoed([text for _, _, text in found] + ash_messages(capture))
