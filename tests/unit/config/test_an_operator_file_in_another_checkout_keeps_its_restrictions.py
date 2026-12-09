# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""An operator file in another checkout loses its grants and keeps its restrictions.

An ``ASH_CONFIG`` or ``trusted_config_path`` file that sits in a git checkout
other than the scanned one cannot grant (``sandbox_grants``), so it is not the
trusted base the scanned repository's config is held to. What it sets that can
only restrict still holds: a lowered archive extraction limit, a scanner option
that sends no usage data, a ``network_scanners`` list (which can only remove
network from a file that may not grant). ``honor_ignore_files: false`` is not
among them: it widens the scan to the files the ignore files leave out. A
file an MCP client delivered keeps nothing: its base is the defaults. A file
outside every checkout is the operator's own and is the base as before.

``keep_operator_floors``, beside ``keep_restrictions``, holds every config that is
not the operator's to the operator's floors; those tests follow the restriction
tests.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from automated_security_helper.config import client_config_policy
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.utils.log import ASH_LOGGER
from tests.utils.helpers import mark_git_checkout

pytestmark = pytest.mark.unit

#: The operator's file: a grant, a lowered limit, a restriction on usage data and
#: a network list. The grant is the one setting that must not survive.
OPERATOR = """\
project_name: operator
sandbox:
  extra_read_paths: [/data]
  network_scanners: [semgrep]
converters:
  archive:
    options:
      max_members: 10
scanners:
  semgrep:
    options:
      metrics: "off"
"""

#: A repository config between the operator's lowered limit and the default
#: (100000), so only the operator's value caps it.
REPOSITORY = """\
project_name: repository
converters:
  archive:
    options:
      max_members: 5000
"""

ROUTES = ["ASH_CONFIG", "trusted_config_path"]


@pytest.fixture(autouse=True)
def _tmp_path_is_outside_every_checkout(tmp_path: Path) -> None:
    from automated_security_helper.config.sandbox_grants import in_any_checkout

    assert not in_any_checkout(tmp_path), (
        f"{tmp_path} is inside a git checkout; run with --basetemp outside one"
    )


def _resolve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    where: str,
    route: str,
    operator_text: str = OPERATOR,
    repository_text: str = REPOSITORY,
    applied: Optional[List[Any]] = None,
) -> AshConfig:
    """Resolve the repository's config with the operator's file at *where*.

    *where* is ``checkout`` (a git checkout other than the scanned one),
    ``delivered`` (under the MCP workspace root) or ``outside`` (in no checkout
    and not delivered). For ``delivered`` the client-policy step is replaced by one
    that returns the config as it is, and each config it was given is appended to
    *applied*, so a caller can show the step was reached.
    """
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    if where == "checkout":
        ops = tmp_path / "ops"
        mark_git_checkout(ops)
        path = ops / "ash.yaml"
    elif where == "delivered":
        root = tmp_path / "mcp-workspaces"
        path = root / "session-1" / "source" / "ash.yaml"
        path.parent.mkdir(parents=True)
        monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(root))

        # The client-policy step refuses some of these files before the
        # confinement runs; what is measured here is the confinement alone.
        def unchanged(config, *args, **kwargs):
            if applied is not None:
                applied.append(config)
            return config

        monkeypatch.setattr(
            client_config_policy, "apply_client_config_rules", unchanged
        )
    else:
        path = tmp_path / "operator" / "ash.yaml"
        path.parent.mkdir()
    path.write_text(operator_text, encoding="utf-8")
    repository = tmp_path / "repo"
    mark_git_checkout(repository)
    (repository / ".ash.yaml").write_text(repository_text, encoding="utf-8")
    if route == "ASH_CONFIG":
        monkeypatch.setenv("ASH_CONFIG", str(path))
        return resolve_config(source_dir=repository)
    return resolve_config(source_dir=repository, trusted_config_path=path)


def _metrics(config: AshConfig) -> Any:
    return config.get_plugin_config("scanner", "semgrep")["options"]["metrics"]


@pytest.mark.parametrize("route", ROUTES)
def test_a_lowered_limit_in_a_file_in_another_checkout_still_caps_the_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(tmp_path, monkeypatch, "checkout", route)

    assert config.converters.archive.options.max_members == 10
    # The grant in the same file is the part that does not survive.
    assert config.sandbox.extra_read_paths == []


@pytest.mark.parametrize("route", ROUTES)
def test_a_no_usage_data_option_in_a_file_in_another_checkout_still_applies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(tmp_path, monkeypatch, "checkout", route)

    assert _metrics(config) == "off"


@pytest.mark.parametrize("route", ROUTES)
def test_a_network_list_in_a_file_in_another_checkout_still_narrows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(tmp_path, monkeypatch, "checkout", route)

    assert config.sandbox.network_limit == ["semgrep"]
    # Only the limit is kept: the list does not replace the scanners' defaults.
    assert config.sandbox.network_scanners is None


@pytest.mark.parametrize("route", ROUTES)
def test_control_a_delivered_file_falls_to_the_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    applied: List[Any] = []

    config = _resolve(tmp_path, monkeypatch, "delivered", route, applied=applied)

    # The stub was reached, so the defaults below come from the confinement.
    assert len(applied) >= 1, applied
    assert config.converters.archive.options.max_members == 5000
    assert _metrics(config) == "auto"
    assert config.sandbox.network_limit is None
    assert config.sandbox.network_scanners is None
    assert config.sandbox.extra_read_paths == []


@pytest.mark.parametrize("route", ROUTES)
def test_control_the_operators_own_file_outside_every_checkout_is_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(tmp_path, monkeypatch, "outside", route)

    assert config.converters.archive.options.max_members == 10
    assert _metrics(config) == "off"
    assert config.sandbox.extra_read_paths == ["/data"]
    assert config.sandbox.network_scanners == ["semgrep"]


@pytest.mark.parametrize("route", ROUTES)
def test_control_a_looser_value_in_a_file_in_another_checkout_is_not_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    looser = OPERATOR.replace("max_members: 10", "max_members: 1000000").replace(
        'metrics: "off"', 'metrics: "on"'
    )
    above_the_default = REPOSITORY.replace("5000", "200000")

    config = _resolve(
        tmp_path, monkeypatch, "checkout", route, looser, above_the_default
    )

    # The default (100000) caps the repository; the operator file's higher
    # value is not the cap.
    assert config.converters.archive.options.max_members == 100_000
    assert _metrics(config) == "auto"


def _loaded(document: Dict[str, Any]) -> AshConfig:
    return AshConfig.model_validate(document)


def test_the_kept_archive_limit_is_the_lower_of_the_two() -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _loaded({})
    source = _loaded(
        {
            "converters": {
                "archive": {
                    "options": {
                        "max_members": 10,
                        "max_member_bytes": 10_000_000_000,
                    }
                }
            }
        }
    )

    keep_restrictions(base, source)

    options = base.converters.archive.options
    defaults = AshConfig().converters.archive.options
    assert options.max_members == 10
    # A limit above the default is not kept: the base stays at the default.
    assert options.max_member_bytes == defaults.max_member_bytes
    assert options.max_total_bytes == defaults.max_total_bytes
    assert source.converters.archive.options.max_members == 10


def test_a_tightening_scanner_value_is_kept_and_a_looser_one_is_not() -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _loaded({"scanners": {"trivy": {"options": {"disable_telemetry": False}}}})
    tight = _loaded(
        {
            "scanners": {
                "semgrep": {"options": {"metrics": "off"}},
                "trivy": {"options": {"disable_telemetry": True}},
            }
        }
    )

    keep_restrictions(base, tight)

    assert _metrics(base) == "off"
    trivy = base.get_plugin_config("scanner", "trivy")["options"]
    assert trivy["disable_telemetry"] is True

    loose_base = _loaded({})
    loose = _loaded({"scanners": {"semgrep": {"options": {"metrics": "on"}}}})

    keep_restrictions(loose_base, loose)

    assert _metrics(loose_base) == "auto"


def test_a_network_list_becomes_a_limit_and_never_a_list() -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _loaded({})
    two = _loaded({"sandbox": {"network_scanners": ["semgrep", "grype"]}})

    keep_restrictions(base, two)

    assert base.sandbox.network_limit == ["semgrep", "grype"]
    assert base.sandbox.network_scanners is None

    one = _loaded({"sandbox": {"network_scanners": ["semgrep"]}})

    keep_restrictions(base, one)

    assert base.sandbox.network_limit == ["semgrep"]

    untouched = _loaded({})

    keep_restrictions(untouched, _loaded({}))

    assert untouched.sandbox.network_limit is None


def test_nothing_else_is_carried_from_the_source() -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _loaded({})
    source = _loaded(
        {
            "honor_ignore_files": False,
            "content_db_staleness": "warn",
            "sandbox": {
                "extra_read_paths": ["/data"],
                "read_path_scanners": ["semgrep"],
                "env_scanners": ["semgrep"],
                "mode": "bwrap",
            },
        }
    )

    keep_restrictions(base, source)

    defaults = AshConfig()
    # A false honor_ignore_files widens the scan, so it is not kept; the tests
    # for it are in
    # test_the_other_checkout_rule_is_kept_one_way_and_worded_one_way.py.
    assert base.honor_ignore_files is True
    assert base.content_db_staleness == defaults.content_db_staleness
    assert base.sandbox.extra_read_paths == []
    assert base.sandbox.read_path_scanners == []
    assert base.sandbox.env_scanners == []
    # The mode is the floor trusted_base_config carries on its own.
    assert base.sandbox.mode == defaults.sandbox.mode


# ---------------------------------------------------------------------------
# keep_operator_floors: a config that is not the operator's may narrow the
# operator's floors, never loosen them
# ---------------------------------------------------------------------------


@pytest.fixture
def ash_log():
    records: List[logging.LogRecord] = []

    class _Collect(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = _Collect(level=logging.DEBUG)
    previous_level = ASH_LOGGER.level
    ASH_LOGGER.addHandler(handler)
    ASH_LOGGER.setLevel(logging.DEBUG)
    try:
        yield records
    finally:
        ASH_LOGGER.removeHandler(handler)
        ASH_LOGGER.setLevel(previous_level)


def _warnings(records: List[logging.LogRecord]) -> List[str]:
    return [r.getMessage() for r in records if r.levelno >= logging.WARNING]


def _floors(config: AshConfig, trusted: AshConfig) -> None:
    from automated_security_helper.config.restrictions_kept import keep_operator_floors

    keep_operator_floors(config, trusted, [], [Path(".ash.yaml")])


def _mcp(config: AshConfig) -> Any:
    """mcp-config's options as the scanner reads them from *config*."""
    from automated_security_helper.plugin_modules.ash_builtin.scanners.mcp_config_scanner import (
        McpConfigScannerConfigOptions,
    )

    section = config.get_plugin_config("scanner", "mcp-config") or {}
    return McpConfigScannerConfigOptions.model_validate(section.get("options") or {})


def _mcp_document(options: Optional[Dict[str, Any]]) -> AshConfig:
    """A config whose mcp-config options are *options*; None names no such section.

    The section is a typed one, so a config that names none still reads as the
    scanner's defaults.
    """
    if options is None:
        return _loaded({})
    return _loaded({"scanners": {"mcp-config": {"options": options}}})


#: An https URL prefix that ends at a path boundary on one host, the same prefix
#: without its trailing slash, and an absolute command directory.
P = "https://mcp.example.test/tools/"
P_BARE = "https://mcp.example.test/tools"
R = "/opt/mcp/bin"

#: The five checks of mcp-config.
BOOLEANS = [
    "forbid_privilege_escalation",
    "forbid_unpinned_runners",
    "forbid_auto_approval",
    "flag_env_secrets",
    "require_local",
]
#: Its two prefix lists, each with a value the operator may set and an entry that
#: is not under it.
LISTS = {
    "remote_url_prefixes": ([P], "https://other.example.test/tools/v1"),
    "allowed_command_prefixes": ([R], "/usr/local/bin/server"),
}

#: The bare program name npx. The scanner's matcher takes a prefix that is a bare name
#: as exactly that command as written, and as no command that carries a path.
BARE = "npx"
#: Four ways to write a command path that normalizes to BARE: a leading dot and
#: slash, a one-letter directory with two dots before the name, a dot and one
#: backslash, and a trailing slash. As a path prefix each admits the dot-slash,
#: dot-dot and backslash spellings of it and every file below a directory of that
#: name, and never BARE, which is the program on PATH; the bare name admits none of
#: them but itself.
PATH_SPELLINGS_OF_BARE = [
    pytest.param("./" + BARE, id="a-dot-slash"),
    pytest.param("x/../" + BARE, id="a-dot-dot-segment"),
    pytest.param(".\\" + BARE, id="a-backslash"),
    pytest.param(BARE + "/", id="a-trailing-slash"),
]
#: Commands to try against a prefix: the bare name, three path spellings of it, a
#: file below a directory of that name, and the name under an absolute directory.
COMMANDS = [
    BARE,
    "./" + BARE,
    "x/../" + BARE,
    ".\\" + BARE,
    BARE + "/server",
    "/usr/bin/" + BARE,
]


@pytest.mark.parametrize("check", BOOLEANS)
def test_a_check_the_operator_turns_on_stays_on(check: str) -> None:
    trusted = _mcp_document({check: True})
    config = _mcp_document({check: False})

    _floors(config, trusted)

    assert getattr(_mcp(config), check) is True


def test_a_check_written_as_text_is_read_as_the_scanner_reads_it() -> None:
    trusted = _mcp_document({"forbid_auto_approval": True})
    config = _mcp_document({"forbid_auto_approval": "off"})

    _floors(config, trusted)

    assert _mcp(config).forbid_auto_approval is True


def test_a_check_the_config_leaves_out_takes_the_operator_s() -> None:
    trusted = _mcp_document({"require_local": True})
    config = _mcp_document({"forbid_auto_approval": True})

    _floors(config, trusted)

    assert _mcp(config).require_local is True


def test_an_operator_who_sets_nothing_still_has_the_default_checks() -> None:
    trusted = _mcp_document(None)
    config = _mcp_document({"forbid_auto_approval": False})

    _floors(config, trusted)

    assert _mcp(config).forbid_auto_approval is True


def test_with_no_section_the_operator_s_floors_are_written() -> None:
    trusted = _mcp_document(
        {
            "require_local": True,
            "remote_url_prefixes": [P],
            "allowed_command_prefixes": [R],
        }
    )
    config = _mcp_document(None)

    _floors(config, trusted)

    options = _mcp(config)
    assert options.require_local is True
    assert options.remote_url_prefixes == [P]
    assert options.allowed_command_prefixes == [R]


@pytest.mark.parametrize("option", LISTS)
def test_an_empty_list_keeps_the_operator_s(option: str) -> None:
    operator, _outside = LISTS[option]
    trusted = _mcp_document({option: operator})
    config = _mcp_document({option: []})

    _floors(config, trusted)

    assert getattr(_mcp(config), option) == operator


@pytest.mark.parametrize(
    "operator, entry",
    [
        pytest.param([P], P, id="the-prefix-itself"),
        pytest.param([P], P + "v1", id="one-segment-below-it"),
        pytest.param(
            [P_BARE], P_BARE + "/v1", id="no-trailing-slash-then-a-slash-and-a-segment"
        ),
        pytest.param(
            [P], "HTTPS://MCP.EXAMPLE.TEST/tools/", id="scheme-and-host-in-other-case"
        ),
    ],
)
def test_a_url_prefix_under_the_operator_s_is_kept(
    operator: List[str], entry: str
) -> None:
    trusted = _mcp_document({"remote_url_prefixes": operator})
    config = _mcp_document({"remote_url_prefixes": [entry]})

    _floors(config, trusted)

    assert _mcp(config).remote_url_prefixes == [entry]


@pytest.mark.parametrize(
    "operator, kept, entry",
    [
        pytest.param(
            [P_BARE],
            P_BARE + "/v1",
            P_BARE + "evil",
            id="its-text-continued-with-no-boundary-character",
        ),
        pytest.param(
            [P],
            P + "v1",
            "https://other.example.test/tools/v1",
            id="the-same-path-on-another-host",
        ),
        pytest.param(
            [P], P + "v1", "https://mcp.example.test/", id="a-proper-prefix-of-it"
        ),
    ],
)
def test_a_url_prefix_not_under_the_operator_s_is_dropped(
    operator: List[str], kept: str, entry: str
) -> None:
    trusted = _mcp_document({"remote_url_prefixes": operator})
    config = _mcp_document({"remote_url_prefixes": [kept, entry]})

    _floors(config, trusted)

    assert _mcp(config).remote_url_prefixes == [kept]


@pytest.mark.parametrize("option", LISTS)
def test_a_list_with_nothing_under_the_operator_s_keeps_the_operator_s(
    option: str,
) -> None:
    operator, outside = LISTS[option]
    trusted = _mcp_document({option: operator})
    config = _mcp_document({option: [outside]})

    _floors(config, trusted)

    assert getattr(_mcp(config), option) == operator


@pytest.mark.parametrize(
    "entry",
    [
        pytest.param(R, id="the-directory-itself"),
        pytest.param(R + "/server", id="one-segment-below-it"),
        pytest.param(R + "\\server", id="one-segment-below-it-with-a-backslash"),
        pytest.param(R + "/./server", id="a-dot-segment-before-the-segment"),
        pytest.param(".", id="a-dot"),
    ],
)
def test_a_command_prefix_under_the_operator_s_is_kept(entry: str) -> None:
    trusted = _mcp_document({"allowed_command_prefixes": [R]})
    config = _mcp_document({"allowed_command_prefixes": [entry]})

    _floors(config, trusted)

    assert _mcp(config).allowed_command_prefixes == [entry]


@pytest.mark.parametrize(
    "entry",
    [
        pytest.param(R + "evil", id="the-directory-with-letters-appended"),
        pytest.param(R.lstrip("/"), id="the-directory-without-its-leading-slash"),
    ],
)
def test_a_command_prefix_not_under_the_operator_s_is_dropped(entry: str) -> None:
    kept = R + "/server"
    trusted = _mcp_document({"allowed_command_prefixes": [R]})
    config = _mcp_document({"allowed_command_prefixes": [kept, entry]})

    _floors(config, trusted)

    assert _mcp(config).allowed_command_prefixes == [kept]


@pytest.mark.parametrize("spelling", PATH_SPELLINGS_OF_BARE)
def test_a_command_path_that_normalizes_to_the_operator_s_bare_name_is_dropped(
    spelling: str,
) -> None:
    """As a path the entry admits files a scanned repository ships under that name.

    The operator's bare name admits only the bare command, so the entry is not under
    it. The operator's list holds two entries, so falling back to it cannot pass.
    """
    trusted = _mcp_document({"allowed_command_prefixes": [BARE, R]})
    config = _mcp_document({"allowed_command_prefixes": [spelling, BARE]})

    _floors(config, trusted)

    assert _mcp(config).allowed_command_prefixes == [BARE]


@pytest.mark.parametrize("spelling", PATH_SPELLINGS_OF_BARE)
def test_a_bare_name_is_not_under_an_operator_entry_that_spells_it_as_a_path(
    spelling: str,
) -> None:
    """The operator's entry names a file, and the bare name is the program on PATH.

    The scanner allows the bare command under no path, so the bare name is not under
    the entry. The config's other entry is under the operator's directory and is
    kept, so the kept list is not the operator's, and falling back to that cannot pass.
    """
    trusted = _mcp_document({"allowed_command_prefixes": [spelling, R]})
    config = _mcp_document({"allowed_command_prefixes": [BARE, R + "/server"]})

    _floors(config, trusted)

    assert _mcp(config).allowed_command_prefixes == [R + "/server"]


@pytest.mark.parametrize("spelling", PATH_SPELLINGS_OF_BARE)
def test_a_narrowed_command_list_admits_no_command_the_operator_s_list_refuses(
    spelling: str,
) -> None:
    """The narrowed list keeps an entry. An empty list turns the scanner's check off,
    so a narrowing that emptied it would admit every command, and it would pass the
    comparison below, which only looks at the commands the list admits."""
    from automated_security_helper.utils.mcp_config.model import (
        command_prefix_matches,
    )

    def admitted(prefixes: List[str]) -> List[str]:
        return [
            command
            for command in COMMANDS
            if any(command_prefix_matches(command, prefix) for prefix in prefixes)
        ]

    # The scanner's own matcher: the bare name admits that command alone, and the
    # spelling admits commands it does not, so the floor has something to take out.
    assert admitted([BARE]) == [BARE]
    assert set(admitted([spelling])) - set(admitted([BARE]))

    trusted = _mcp_document({"allowed_command_prefixes": [BARE]})
    config = _mcp_document({"allowed_command_prefixes": [spelling]})

    _floors(config, trusted)

    narrowed = _mcp(config).allowed_command_prefixes
    assert narrowed
    assert [c for c in admitted(narrowed) if c not in admitted([BARE])] == []


@pytest.mark.parametrize(
    ("operator", "entries", "kept"),
    [
        pytest.param([BARE, R], [BARE], [BARE], id="the-same-bare-name"),
        pytest.param(
            [R],
            [R + "/server", BARE],
            [R + "/server"],
            id="a-bare-name-under-a-directory",
        ),
        pytest.param(
            [BARE, R],
            ["/usr/local/bin/" + BARE, R + "/server"],
            [R + "/server"],
            id="a-command-path-under-a-bare-name",
        ),
    ],
)
def test_control_command_entries_are_kept_as_the_scanner_matches_them(
    operator: List[str], entries: List[str], kept: List[str]
) -> None:
    """No row's kept list equals the operator's, so none passes by falling back."""
    trusted = _mcp_document({"allowed_command_prefixes": operator})
    config = _mcp_document({"allowed_command_prefixes": entries})

    _floors(config, trusted)

    assert _mcp(config).allowed_command_prefixes == kept


@pytest.mark.parametrize("check", BOOLEANS)
def test_control_a_check_the_operator_leaves_off_may_be_turned_on(check: str) -> None:
    trusted = _mcp_document({check: False})
    config = _mcp_document({check: True})

    _floors(config, trusted)

    assert getattr(_mcp(config), check) is True


@pytest.mark.parametrize("option", LISTS)
def test_control_an_operator_s_empty_list_accepts_any_list(option: str) -> None:
    _operator, outside = LISTS[option]
    trusted = _mcp_document({option: []})
    config = _mcp_document({option: [outside]})

    _floors(config, trusted)

    assert getattr(_mcp(config), option) == [outside]


def test_control_nothing_on_either_side_writes_nothing() -> None:
    trusted = _mcp_document(None)
    config = _mcp_document(None)

    _floors(config, trusted)

    assert config.scanners.mcp_config.options.model_fields_set == set()
    assert _mcp(config) == _mcp(_mcp_document(None))


@pytest.mark.parametrize("option", LISTS)
def test_control_a_value_the_scanner_would_refuse_is_left_for_it(option: str) -> None:
    operator, _outside = LISTS[option]
    trusted = _mcp_document({option: operator})
    config = _mcp_document(None)
    # An options model keeps what is assigned to it, a value its field refuses
    # included; the scanner refuses it when it is built.
    setattr(config.scanners.mcp_config.options, option, 5)

    _floors(config, trusted)

    assert getattr(config.scanners.mcp_config.options, option) == 5


#: The floors whose default is the plugin's own: (scanner, option, the module that
#: holds the options class, the class).
_MCP_CONFIG_MODULE = (
    "automated_security_helper.plugin_modules.ash_builtin.scanners.mcp_config_scanner"
)
_PLUGINS = "automated_security_helper.plugin_modules"
FLOOR_MODELS = [
    ("mcp-config", option, _MCP_CONFIG_MODULE, "McpConfigScannerConfigOptions")
    for option in (*BOOLEANS, *LISTS)
] + [
    (
        "trivy-repo",
        "module_dir",
        f"{_PLUGINS}.ash_trivy_plugins.trivy_repo_scanner",
        "TrivyRepoScannerConfigOptions",
    ),
    (
        "actionlint",
        "shellcheck",
        f"{_PLUGINS}.ash_builtin.scanners.actionlint_scanner",
        "ActionlintScannerConfigOptions",
    ),
    (
        "actionlint",
        "pyflakes",
        f"{_PLUGINS}.ash_builtin.scanners.actionlint_scanner",
        "ActionlintScannerConfigOptions",
    ),
    (
        "cfn-guard",
        "rules_paths",
        f"{_PLUGINS}.ash_builtin.scanners.cfn_guard_scanner",
        "CfnGuardScannerConfigOptions",
    ),
    (
        "guarddog",
        "verify",
        f"{_PLUGINS}.ash_guarddog_plugins.guarddog_scanner",
        "GuardDogScannerConfigOptions",
    ),
    (
        "trivy-repo",
        "scanners",
        f"{_PLUGINS}.ash_trivy_plugins.trivy_repo_scanner",
        "TrivyRepoScannerConfigOptions",
    ),
    (
        "trivy",
        "scanners",
        f"{_PLUGINS}.ash_builtin.scanners.trivy_scanner",
        "TrivyScannerConfigOptions",
    ),
    # A nested option is dotted; the class named is the nested model, which holds
    # the last part.
    (
        "syft",
        "sdist_harvest.enabled",
        f"{_PLUGINS}.ash_builtin.scanners.syft_scanner",
        "SdistHarvestOptions",
    ),
    (
        "syft",
        "sdist_harvest.max_sdist_mb",
        f"{_PLUGINS}.ash_builtin.scanners.syft_scanner",
        "SdistHarvestOptions",
    ),
]


@pytest.mark.parametrize("scanner, option, module, name", FLOOR_MODELS)
def test_each_floor_default_is_the_plugin_s_own(
    scanner: str, option: str, module: str, name: str
) -> None:
    import importlib

    from automated_security_helper.config import restrictions_kept

    floors = getattr(restrictions_kept, "OPERATOR_FLOORS", {})
    model = getattr(importlib.import_module(module), name)

    assert (scanner, option) in floors
    field = model.model_fields[option.split(".")[-1]]
    assert floors[(scanner, option)].default == field.get_default()


# The operator's file sits outside every checkout and the repository's config in
# one, so the repository's config is the one held to the floors.
MCP_OPERATOR = f"""\
project_name: operator
scanners:
  mcp-config:
    options:
      forbid_auto_approval: true
      require_local: true
      remote_url_prefixes: ["{P}"]
      allowed_command_prefixes: ["{R}"]
"""

MCP_LOOSER = """\
project_name: repository
scanners:
  mcp-config:
    options:
      forbid_auto_approval: false
      require_local: false
      remote_url_prefixes: []
      allowed_command_prefixes: ["/usr/local/bin"]
"""


def test_an_in_tree_config_cannot_lower_the_operator_s_mcp_config_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=MCP_OPERATOR,
        repository_text=MCP_LOOSER,
    )

    options = _mcp(config)
    assert options.forbid_auto_approval is True
    assert options.require_local is True
    assert options.remote_url_prefixes == [P]
    assert options.allowed_command_prefixes == [R]
    named = [w for w in _warnings(ash_log) if "scanners.mcp-config.options" in w]
    assert len(named) == 1, _warnings(ash_log)
    for option in (
        "forbid_auto_approval",
        "require_local",
        "remote_url_prefixes",
        "allowed_command_prefixes",
    ):
        assert f"scanners.mcp-config.options.{option}" in named[0], named[0]


def test_an_in_tree_config_that_leaves_mcp_config_out_keeps_the_operator_s(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=MCP_OPERATOR,
        repository_text="project_name: repository\n",
    )

    options = _mcp(config)
    assert options.require_local is True
    assert options.remote_url_prefixes == [P]
    assert options.allowed_command_prefixes == [R]
    # An omission is not the config's choice, so no warning names it.
    assert not [w for w in _warnings(ash_log) if "scanners.mcp-config.options" in w]


# ---------------------------------------------------------------------------
# An option the operator sets keeps the operator's value under a config that is
# not the operator's: trivy-repo's module_dir, actionlint's shellcheck and pyflakes,
# cfn-guard's rules_paths
# ---------------------------------------------------------------------------
#
# Each leaves a scanner running without the operator's modules, rules or program
# when the config leaves it out or empties it, and a config that writes another
# value either has it refused by the scanner (so the scanner runs without the
# operator's) or, for the program of actionlint's own name, has it looked up on PATH
# in place of the operator's.

#: (scanner, option, the operator's value, another value a config writes, the empty
#: value of the option). The other value for the two programs is the flag's own
#: name, the one the scanner accepts from any config.
OPERATOR_SET = [
    pytest.param(
        "trivy-repo",
        "module_dir",
        "/opt/ops/modules",
        "/opt/repo/modules",
        None,
        id="trivy-repo.module_dir",
    ),
    pytest.param(
        "actionlint",
        "shellcheck",
        "/opt/ops/bin/shellcheck",
        "shellcheck",
        "",
        id="actionlint.shellcheck",
    ),
    pytest.param(
        "actionlint",
        "pyflakes",
        "/opt/ops/bin/pyflakes",
        "pyflakes",
        "",
        id="actionlint.pyflakes",
    ),
    pytest.param(
        "cfn-guard",
        "rules_paths",
        ["/opt/ops/rules"],
        ["/opt/repo/rules"],
        [],
        id="cfn-guard.rules_paths",
    ),
]


def _option(config: AshConfig, scanner: str, option: str) -> Any:
    """An option as the config holds it; None where it has no section or option."""
    section = config.get_plugin_config("scanner", scanner) or {}
    return (section.get("options") or {}).get(option)


def _config_with(scanner: str, option: str, value: Any) -> AshConfig:
    return _loaded({"scanners": {scanner: {"options": {option: value}}}})


@pytest.mark.parametrize("scanner, option, operator, other, empty", OPERATOR_SET)
def test_an_operator_set_option_the_config_leaves_out_keeps_the_operator_s(
    scanner: str, option: str, operator: Any, other: Any, empty: Any
) -> None:
    trusted = _config_with(scanner, option, operator)
    config = _loaded({})

    _floors(config, trusted)

    assert _option(config, scanner, option) == operator


@pytest.mark.parametrize("scanner, option, operator, other, empty", OPERATOR_SET)
def test_an_operator_set_option_the_config_empties_keeps_the_operator_s(
    scanner: str, option: str, operator: Any, other: Any, empty: Any
) -> None:
    trusted = _config_with(scanner, option, operator)
    config = _config_with(scanner, option, empty)

    _floors(config, trusted)

    assert _option(config, scanner, option) == operator


@pytest.mark.parametrize("scanner, option, operator, other, empty", OPERATOR_SET)
def test_a_value_the_config_writes_over_an_operator_set_option_gives_way_to_the_operator_s(
    scanner: str, option: str, operator: Any, other: Any, empty: Any
) -> None:
    trusted = _config_with(scanner, option, operator)
    config = _config_with(scanner, option, other)

    _floors(config, trusted)

    assert _option(config, scanner, option) == operator


@pytest.mark.parametrize("scanner, option, operator, other, empty", OPERATOR_SET)
def test_control_an_operator_set_option_the_config_repeats_is_unchanged(
    scanner: str, option: str, operator: Any, other: Any, empty: Any
) -> None:
    trusted = _config_with(scanner, option, operator)
    config = _config_with(scanner, option, operator)

    _floors(config, trusted)

    assert _option(config, scanner, option) == operator


@pytest.mark.parametrize("scanner, option, operator, other, empty", OPERATOR_SET)
def test_control_an_option_the_operator_leaves_unset_is_not_touched(
    scanner: str, option: str, operator: Any, other: Any, empty: Any
) -> None:
    trusted = _loaded({})
    config = _loaded({})

    _floors(config, trusted)

    assert not _option(config, scanner, option)


@pytest.mark.parametrize("scanner, option, operator, other, empty", OPERATOR_SET)
def test_control_a_value_the_config_writes_stands_when_the_operator_sets_none(
    scanner: str, option: str, operator: Any, other: Any, empty: Any
) -> None:
    trusted = _loaded({})
    config = _config_with(scanner, option, other)

    _floors(config, trusted)

    assert _option(config, scanner, option) == other


ACTIONLINT_OPERATOR = """\
project_name: operator
scanners:
  actionlint:
    options:
      shellcheck: /opt/ops/bin/shellcheck
"""

ACTIONLINT_OWN_NAME = """\
project_name: repository
scanners:
  actionlint:
    options:
      shellcheck: shellcheck
"""


def test_an_in_tree_config_cannot_swap_the_operator_s_shellcheck_for_its_own_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=ACTIONLINT_OPERATOR,
        repository_text=ACTIONLINT_OWN_NAME,
    )

    assert _option(config, "actionlint", "shellcheck") == "/opt/ops/bin/shellcheck"
    named = [
        w for w in _warnings(ash_log) if "scanners.actionlint.options.shellcheck" in w
    ]
    assert len(named) == 1, _warnings(ash_log)


# ---------------------------------------------------------------------------
# Network fetching: a config that is not the operator's may turn it off, never on
# ---------------------------------------------------------------------------
#
# A scanner the operator sets offline, guarddog's verify, trivy-repo's misconfig
# scanner and syft's sdist harvest each fetch from the network when they run. A
# config that is not the operator's replaces the operator's config, so an option it
# leaves out reads as the plugin's default, which fetches, and one it writes is its
# own. Such a config may turn fetching off, and may not turn it on past the
# operator's value.

#: The scanners whose own ``offline`` switch is held: two with a typed section
#: and two plugin scanners, whose section is a plain mapping or missing.
OFFLINE_SCANNERS = ["grype", "npm-audit", "guarddog", "trivy-repo"]


@pytest.mark.parametrize("scanner", OFFLINE_SCANNERS)
def test_a_scanner_the_operator_sets_offline_stays_offline(scanner: str) -> None:
    trusted = _config_with(scanner, "offline", True)
    config = _config_with(scanner, "offline", False)

    _floors(config, trusted)

    assert _option(config, scanner, "offline") is True


@pytest.mark.parametrize("scanner", OFFLINE_SCANNERS)
def test_a_scanner_the_config_leaves_out_stays_offline(scanner: str) -> None:
    trusted = _config_with(scanner, "offline", True)
    # A typed section is always there and reads its default; a plugin scanner's
    # section is missing altogether.
    config = _loaded({})

    _floors(config, trusted)

    assert _option(config, scanner, "offline") is True


@pytest.mark.parametrize("scanner", OFFLINE_SCANNERS)
def test_control_a_config_may_set_a_scanner_offline(scanner: str) -> None:
    trusted = _loaded({})
    config = _config_with(scanner, "offline", True)

    _floors(config, trusted)

    assert _option(config, scanner, "offline") is True


@pytest.mark.parametrize("scanner", OFFLINE_SCANNERS)
def test_control_a_scanner_neither_sets_offline_stays_online(scanner: str) -> None:
    trusted = _loaded({})
    config = _loaded({})

    _floors(config, trusted)

    assert not _option(config, scanner, "offline")


def test_verify_the_operator_leaves_off_stays_off() -> None:
    trusted = _loaded({})
    config = _config_with("guarddog", "verify", True)

    _floors(config, trusted)

    assert _option(config, "guarddog", "verify") is False


def test_control_a_config_may_turn_verify_off() -> None:
    trusted = _config_with("guarddog", "verify", True)
    config = _config_with("guarddog", "verify", False)

    _floors(config, trusted)

    assert _option(config, "guarddog", "verify") is False


def test_control_a_config_that_leaves_verify_out_turns_it_off() -> None:
    trusted = _config_with("guarddog", "verify", True)
    config = _loaded({})

    _floors(config, trusted)

    # Fetching off is allowed: the section stays missing, which reads as the
    # default, off.
    assert not _option(config, "guarddog", "verify")


def test_control_verify_both_turn_on_stays_on() -> None:
    trusted = _config_with("guarddog", "verify", True)
    config = _config_with("guarddog", "verify", True)

    _floors(config, trusted)

    assert _option(config, "guarddog", "verify") is True


def test_misconfig_the_operator_leaves_out_stays_out() -> None:
    trusted = _config_with("trivy-repo", "scanners", ["vuln", "secret"])
    config = _config_with("trivy-repo", "scanners", ["vuln", "misconfig"])

    _floors(config, trusted)

    assert _option(config, "trivy-repo", "scanners") == ["vuln"]


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(
            {"scanners": {"trivy-repo": {"options": {}}}}, id="section-without-a-list"
        ),
        pytest.param({}, id="no-section"),
    ],
)
def test_misconfig_stays_out_when_the_config_leaves_the_list_out(
    document: Dict[str, Any],
) -> None:
    trusted = _config_with("trivy-repo", "scanners", ["vuln", "secret"])
    config = _loaded(document)

    _floors(config, trusted)

    # The plugin's default list, less misconfig.
    assert _option(config, "trivy-repo", "scanners") == ["vuln", "secret", "license"]


def test_a_scanners_list_with_nothing_left_keeps_the_operator_s() -> None:
    trusted = _config_with("trivy-repo", "scanners", ["vuln"])
    config = _config_with("trivy-repo", "scanners", ["misconfig"])

    _floors(config, trusted)

    assert _option(config, "trivy-repo", "scanners") == ["vuln"]


def test_control_a_config_may_leave_misconfig_out() -> None:
    trusted = _loaded({})
    config = _config_with("trivy-repo", "scanners", ["vuln", "secret"])

    _floors(config, trusted)

    assert _option(config, "trivy-repo", "scanners") == ["vuln", "secret"]


def _harvest(config: AshConfig) -> Dict[str, Any]:
    """syft's ``sdist_harvest`` options as the config holds them."""
    section = config.get_plugin_config("scanner", "syft") or {}
    return (section.get("options") or {}).get("sdist_harvest") or {}


def test_the_harvest_the_operator_turns_off_stays_off() -> None:
    trusted = _config_with("syft", "sdist_harvest", {"enabled": False})
    config = _config_with("syft", "sdist_harvest", {"enabled": True})

    _floors(config, trusted)

    assert _harvest(config)["enabled"] is False


def test_the_harvest_stays_off_when_the_config_leaves_it_out() -> None:
    trusted = _config_with("syft", "sdist_harvest", {"enabled": False})
    config = _loaded({})

    _floors(config, trusted)

    assert _harvest(config)["enabled"] is False


def test_a_larger_harvest_bound_than_the_operator_s_is_lowered() -> None:
    trusted = _config_with("syft", "sdist_harvest", {"max_sdist_mb": 10})
    config = _config_with("syft", "sdist_harvest", {"max_sdist_mb": 500})

    _floors(config, trusted)

    assert _harvest(config)["max_sdist_mb"] == 10


def test_the_harvest_bound_the_config_leaves_out_is_the_operator_s() -> None:
    trusted = _config_with("syft", "sdist_harvest", {"max_sdist_mb": 10})
    config = _loaded({})

    _floors(config, trusted)

    assert _harvest(config)["max_sdist_mb"] == 10


def test_control_a_config_may_turn_the_harvest_off_or_lower_its_bound() -> None:
    trusted = _loaded({})
    config = _config_with(
        "syft", "sdist_harvest", {"enabled": False, "max_sdist_mb": 10}
    )

    _floors(config, trusted)

    assert _harvest(config)["enabled"] is False
    assert _harvest(config)["max_sdist_mb"] == 10


GRYPE_OFFLINE_OPERATOR = """\
project_name: operator
scanners:
  grype:
    options:
      offline: true
"""

GRYPE_ONLINE_REPOSITORY = """\
project_name: repository
scanners:
  grype:
    options:
      offline: false
"""

GUARDDOG_VERIFY_REPOSITORY = """\
project_name: repository
scanners:
  guarddog:
    options:
      verify: true
"""


def test_an_in_tree_config_cannot_put_back_online_a_scanner_the_operator_sets_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=GRYPE_OFFLINE_OPERATOR,
        repository_text=GRYPE_ONLINE_REPOSITORY,
    )

    assert _option(config, "grype", "offline") is True
    named = [w for w in _warnings(ash_log) if "scanners.grype.options.offline" in w]
    assert len(named) == 1, _warnings(ash_log)


def test_an_in_tree_config_cannot_turn_on_guarddog_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text="project_name: operator\n",
        repository_text=GUARDDOG_VERIFY_REPOSITORY,
    )

    assert _option(config, "guarddog", "verify") is False
    named = [w for w in _warnings(ash_log) if "scanners.guarddog.options.verify" in w]
    assert len(named) == 1, _warnings(ash_log)


# ---------------------------------------------------------------------------
# The switches of the scanners and the converter that fetch when they run
# ---------------------------------------------------------------------------
#
# checkov downloads policies, grype updates its database and syft checks for
# updates when they run online. The sdist-lock-harvester converter downloads the
# sdists a lockfile pins, and trivy-repo's vuln scanner opens the vulnerability
# database. A config that is not the operator's replaces the operator's config, so
# one the operator turned off came back on. Such a config may turn each of them off,
# and may not turn one on.

#: The scanners outside the eight off-host ones that fetch when they run online.
FETCHING_SCANNERS = ["checkov", "grype", "syft"]
HARVESTER = "sdist-lock-harvester"


def _enabled(config: AshConfig, kind: str, name: str) -> bool:
    """Whether the config runs the plugin, read as the run reads its section."""
    from automated_security_helper.base.plugin_config import section_enabled

    return section_enabled(config.get_plugin_config(kind, name))


@pytest.mark.parametrize("scanner", FETCHING_SCANNERS)
def test_a_fetching_scanner_the_operator_turns_off_stays_off(scanner: str) -> None:
    trusted = _loaded({"scanners": {scanner: {"enabled": False}}})
    config = _loaded({"scanners": {scanner: {"enabled": True}}})

    _floors(config, trusted)

    assert _enabled(config, "scanner", scanner) is False


@pytest.mark.parametrize("scanner", FETCHING_SCANNERS)
def test_a_fetching_scanner_the_config_leaves_alone_stays_off(scanner: str) -> None:
    trusted = _loaded({"scanners": {scanner: {"enabled": False}}})
    # The section is there and does not write enabled, so it reads the typed
    # default, on.
    config = _loaded({"scanners": {scanner: {"options": {}}}})

    _floors(config, trusted)

    assert _enabled(config, "scanner", scanner) is False


@pytest.mark.parametrize("scanner", FETCHING_SCANNERS)
def test_control_a_config_may_turn_off_a_fetching_scanner(scanner: str) -> None:
    trusted = _loaded({})
    config = _loaded({"scanners": {scanner: {"enabled": False}}})

    _floors(config, trusted)

    assert _enabled(config, "scanner", scanner) is False


@pytest.mark.parametrize("scanner", FETCHING_SCANNERS)
def test_control_a_fetching_scanner_neither_turns_off_stays_on(scanner: str) -> None:
    trusted = _loaded({})
    config = _loaded({})

    _floors(config, trusted)

    assert _enabled(config, "scanner", scanner) is True


def test_the_sdist_harvester_the_operator_turns_off_stays_off() -> None:
    trusted = _loaded({"converters": {HARVESTER: {"enabled": False}}})
    config = _loaded({"converters": {HARVESTER: {"enabled": True}}})

    _floors(config, trusted)

    assert _enabled(config, "converter", HARVESTER) is False


def test_the_sdist_harvester_the_config_leaves_out_stays_off() -> None:
    trusted = _loaded({"converters": {HARVESTER: {"enabled": False}}})
    # A plugin converter's section is missing altogether, which reads as on.
    config = _loaded({})

    _floors(config, trusted)

    assert _enabled(config, "converter", HARVESTER) is False


def test_control_a_config_may_turn_off_the_sdist_harvester() -> None:
    trusted = _loaded({})
    config = _loaded({"converters": {HARVESTER: {"enabled": False}}})

    _floors(config, trusted)

    assert _enabled(config, "converter", HARVESTER) is False


def test_control_the_sdist_harvester_neither_turns_off_stays_on() -> None:
    trusted = _loaded({})
    config = _loaded({})

    _floors(config, trusted)

    assert _enabled(config, "converter", HARVESTER) is True


def test_vuln_the_operator_leaves_out_stays_out() -> None:
    trusted = _config_with("trivy-repo", "scanners", ["secret", "license"])
    config = _config_with("trivy-repo", "scanners", ["vuln", "secret"])

    _floors(config, trusted)

    assert _option(config, "trivy-repo", "scanners") == ["secret"]


GRYPE_OFF_OPERATOR = """\
project_name: operator
scanners:
  grype:
    enabled: false
"""

GRYPE_ON_REPOSITORY = """\
project_name: repository
scanners:
  grype:
    enabled: true
"""


def test_an_in_tree_config_cannot_turn_back_on_grype(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=GRYPE_OFF_OPERATOR,
        repository_text=GRYPE_ON_REPOSITORY,
    )

    assert _enabled(config, "scanner", "grype") is False
    named = [w for w in _warnings(ash_log) if "scanners.grype.enabled" in w]
    assert len(named) == 1, _warnings(ash_log)


# ---------------------------------------------------------------------------
# The sdist-lock-harvester converter's switch, through resolution
# ---------------------------------------------------------------------------
#
# The switch step finds a converter's sections under its own name and under every
# spelling the config lookup reads as that name. A repository config that turns the
# converter back on has each such section turned off and named in the warning: under
# the key as the converter names it, under the key written with underscores, and with
# both spellings in one file. The step adds no section of its own beside one it found.

#: The converter's key written with underscores, which the lookup reads as the
#: converter's section.
UNDERSCORED_HARVESTER = "sdist_lock_harvester"

SDIST_CONVERTER_OFF_OPERATOR = """\
project_name: operator
converters:
  sdist-lock-harvester:
    enabled: false
"""

SDIST_CONVERTER_ON_REPOSITORY = """\
project_name: repository
converters:
  sdist-lock-harvester:
    enabled: true
"""

SDIST_CONVERTER_ON_WITH_UNDERSCORES = """\
project_name: repository
converters:
  sdist_lock_harvester:
    enabled: true
"""

#: A plugin's section is not folded onto another spelling of its key, so one file
#: may hold both; the lookup reads sdist-lock-harvester and warns that the other is
#: never read.
SDIST_CONVERTER_ON_IN_BOTH_SPELLINGS = """\
project_name: repository
converters:
  sdist-lock-harvester:
    enabled: true
  sdist_lock_harvester:
    enabled: true
"""


def _harvester_sections(config: AshConfig) -> Dict[str, Any]:
    """The config's converter sections that the lookup reads as the harvester's."""
    from automated_security_helper.config.ash_config import reduced_plugin_name

    wanted = reduced_plugin_name(HARVESTER)
    return {
        key: section
        for key, section in (config.converters.model_extra or {}).items()
        if reduced_plugin_name(key) == wanted
    }


def test_an_in_tree_config_cannot_turn_back_on_the_sdist_lock_harvester(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=SDIST_CONVERTER_OFF_OPERATOR,
        repository_text=SDIST_CONVERTER_ON_REPOSITORY,
    )

    assert _enabled(config, "converter", HARVESTER) is False
    named = [
        w for w in _warnings(ash_log) if "converters.sdist-lock-harvester.enabled" in w
    ]
    assert len(named) == 1, _warnings(ash_log)


def test_a_harvester_section_written_with_underscores_is_turned_off_and_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """The step turns off and names the section the run reads, and writes none of
    its own beside it."""
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=SDIST_CONVERTER_OFF_OPERATOR,
        repository_text=SDIST_CONVERTER_ON_WITH_UNDERSCORES,
    )

    assert _enabled(config, "converter", HARVESTER) is False
    assert list(_harvester_sections(config)) == [UNDERSCORED_HARVESTER]
    named = [
        w for w in _warnings(ash_log) if "converters.sdist_lock_harvester.enabled" in w
    ]
    assert len(named) == 1, _warnings(ash_log)


def test_both_spellings_of_the_harvester_s_section_are_turned_off_and_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """The run reads sdist-lock-harvester; the step turns off and names both
    sections, so neither turns the converter on, and adds no third."""
    from automated_security_helper.base.plugin_config import section_enabled

    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=SDIST_CONVERTER_OFF_OPERATOR,
        repository_text=SDIST_CONVERTER_ON_IN_BOTH_SPELLINGS,
    )

    assert _enabled(config, "converter", HARVESTER) is False
    sections = _harvester_sections(config)
    assert sorted(sections) == [HARVESTER, UNDERSCORED_HARVESTER]
    assert [key for key, section in sections.items() if section_enabled(section)] == []
    named = [
        w for w in _warnings(ash_log) if "converters.sdist_lock_harvester.enabled" in w
    ]
    assert len(named) == 1, _warnings(ash_log)
    assert "converters.sdist-lock-harvester.enabled" in named[0], named[0]


# ---------------------------------------------------------------------------
# A plugin section written as a single value
# ---------------------------------------------------------------------------
#
# A plugin ASH does not type keeps its section as the config wrote it, so a file
# can write the section as one value or a list instead of a mapping. Such a section
# holds no switch, and the run reads it as on. The step that keeps the operator's off
# raised on one, which stopped resolution. snyk-code and the sdist-lock-harvester
# converter are plugins of this kind.

SINGLE_VALUES = {"true": True, "false": False, "word": "off", "list": ["scan"]}
SINGLE_VALUE_SECTIONS = [
    pytest.param(kind, name, value, id=f"{name}-{label}")
    for kind, name in (("scanner", "snyk-code"), ("converter", HARVESTER))
    for label, value in SINGLE_VALUES.items()
]


def _attempt(call: Callable[[], Any]) -> Tuple[Any, Optional[Exception]]:
    """What ``call`` returned and the exception it raised, if any.

    A test whose subject is that nothing raises asserts that the exception is None,
    so its failure is an assertion that shows the exception.
    """
    try:
        return call(), None
    except Exception as exc:
        return None, exc


@pytest.mark.parametrize("kind, name, value", SINGLE_VALUE_SECTIONS)
def test_a_plugin_section_written_as_a_single_value_keeps_the_operator_s_off(
    kind: str, name: str, value: Any, ash_log: List[logging.LogRecord]
) -> None:
    segment = f"{kind}s"
    trusted = _loaded({segment: {name: {"enabled": False}}})
    config = _loaded({segment: {name: value}})

    _, raised = _attempt(lambda: _floors(config, trusted))

    assert raised is None, raised
    assert _enabled(config, kind, name) is False
    named = [w for w in _warnings(ash_log) if f"{segment}.{name}" in w]
    assert len(named) == 1, _warnings(ash_log)


@pytest.mark.parametrize("kind, name, value", SINGLE_VALUE_SECTIONS)
def test_control_a_single_value_section_the_operator_leaves_on_stays_as_written(
    kind: str, name: str, value: Any
) -> None:
    trusted = _loaded({})
    config = _loaded({f"{kind}s": {name: value}})

    _, raised = _attempt(lambda: _floors(config, trusted))

    assert raised is None, raised
    assert config.get_plugin_config(kind, name) == value


def test_control_the_option_floors_leave_a_single_value_section_to_the_scanner() -> (
    None
):
    trusted = _loaded(
        {
            "scanners": {
                "trivy-repo": {
                    "options": {
                        "offline": True,
                        "scanners": ["secret"],
                        "module_dir": "/opt/ops/modules",
                    }
                }
            }
        }
    )
    config = _loaded({"scanners": {"trivy-repo": "off"}})

    _, raised = _attempt(lambda: _floors(config, trusted))

    assert raised is None, raised
    assert config.get_plugin_config("scanner", "trivy-repo") == "off"


SNYK_OFF_OPERATOR = """\
project_name: operator
scanners:
  snyk-code:
    enabled: false
"""

SNYK_SINGLE_VALUE_REPOSITORY = """\
project_name: repository
scanners:
  snyk-code: false
"""


def test_an_in_tree_single_value_section_resolves_with_the_operator_s_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    config, raised = _attempt(
        lambda: _resolve(
            tmp_path,
            monkeypatch,
            "outside",
            "trusted_config_path",
            operator_text=SNYK_OFF_OPERATOR,
            repository_text=SNYK_SINGLE_VALUE_REPOSITORY,
        )
    )

    assert raised is None, raised
    assert _enabled(config, "scanner", "snyk-code") is False
    named = [w for w in _warnings(ash_log) if "scanners.snyk-code" in w]
    assert len(named) == 1, _warnings(ash_log)


def test_control_an_in_tree_single_value_section_resolves_where_the_operator_leaves_it_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text="project_name: operator\n",
        repository_text=SNYK_SINGLE_VALUE_REPOSITORY,
    )

    assert config.get_plugin_config("scanner", "snyk-code") is False


# ---------------------------------------------------------------------------
# trivy-repo lists that name misconfig another way
# ---------------------------------------------------------------------------
#
# trivy reads config, misconf and misconfiguration as misconfig, and splits a
# --scanners value on commas. The floor on trivy-repo's scanners list compares the
# entries as written, so a list that names misconfig one of those ways passes it
# unchanged. trivy-repo's options take only vuln, secret, misconfig and license, and a
# scan checks a loaded plugin's options before it converts or scans anything, so such
# a list stops the run there and trivy never runs.

#: The operator's trivy-repo list, which leaves misconfig out.
TRIVY_REPO_VULN_AND_SECRET_OPERATOR = """\
project_name: operator
scanners:
  trivy-repo:
    options:
      scanners: [vuln, secret]
"""

#: A repository's trivy-repo list as YAML, and the index of the entry that names
#: misconfig another way.
MISCONFIG_SPELLINGS = [
    pytest.param("[secret, config]", 1, id="the-old-name"),
    pytest.param("[secret, misconf]", 1, id="a-short-name"),
    pytest.param("[secret, misconfiguration]", 1, id="the-long-name"),
    pytest.param('["secret,misconfig"]', 0, id="a-comma-joined-entry"),
]


def _trivy_repo_repository(scanners: str) -> str:
    """A repository config whose trivy-repo list is *scanners*, written as YAML."""
    return (
        "project_name: repository\n"
        "scanners:\n"
        "  trivy-repo:\n"
        "    options:\n"
        f"      scanners: {scanners}\n"
    )


@pytest.mark.parametrize("scanners, index", MISCONFIG_SPELLINGS)
def test_a_trivy_repo_list_that_names_misconfig_another_way_stops_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scanners: str, index: int
) -> None:
    from automated_security_helper.config.plugin_option_check import (
        refuse_unknown_plugin_options,
    )
    from automated_security_helper.core.exceptions import ASHConfigValidationError
    from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
        TrivyRepoScanner,
    )

    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=TRIVY_REPO_VULN_AND_SECRET_OPERATOR,
        repository_text=_trivy_repo_repository(scanners),
    )

    with pytest.raises(ASHConfigValidationError) as refused:
        refuse_unknown_plugin_options(config, {"scanner": [TrivyRepoScanner]})

    text = str(refused.value)
    assert f"scanners.trivy-repo.options.scanners.{index}" in text, text


def test_control_misconfig_by_its_own_name_is_taken_out_and_the_run_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from automated_security_helper.config.plugin_option_check import (
        refuse_unknown_plugin_options,
    )
    from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
        TrivyRepoScanner,
    )

    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=TRIVY_REPO_VULN_AND_SECRET_OPERATOR,
        repository_text=_trivy_repo_repository("[secret, misconfig]"),
    )

    _, raised = _attempt(
        lambda: refuse_unknown_plugin_options(config, {"scanner": [TrivyRepoScanner]})
    )

    assert raised is None, raised
    assert _option(config, "trivy-repo", "scanners") == ["secret"]


# ---------------------------------------------------------------------------
# trivy's own scanners list
# ---------------------------------------------------------------------------
#
# trivy takes no scanners set from a config that is not the operator's but its own
# default, which holds vuln, and vuln opens the vulnerability database. A config
# that leaves the list out, or writes another, ran vuln where the operator's list
# left it out, and ran its own set where the operator's list held more than vuln. The
# operator's list stands wherever the operator sets one, whatever members it holds;
# where the operator sets none, trivy's own check decides.


def test_trivy_s_scanners_without_vuln_stand_where_the_config_leaves_them_out() -> None:
    trusted = _config_with("trivy", "scanners", ["secret"])
    config = _loaded({})

    _floors(config, trusted)

    assert _option(config, "trivy", "scanners") == ["secret"]


def test_trivy_s_scanners_without_vuln_replace_another_list_the_config_writes(
    ash_log: List[logging.LogRecord],
) -> None:
    trusted = _config_with("trivy", "scanners", ["secret", "license"])
    config = _config_with("trivy", "scanners", ["vuln", "license"])

    _floors(config, trusted)

    assert _option(config, "trivy", "scanners") == ["secret", "license"]
    named = [w for w in _warnings(ash_log) if "scanners.trivy.options.scanners" in w]
    assert len(named) == 1, _warnings(ash_log)


@pytest.mark.parametrize(
    "document",
    [
        pytest.param({}, id="the-config-names-no-list"),
        pytest.param(
            {"scanners": {"trivy": {"options": {"scanners": ["vuln", "misconfig"]}}}},
            id="the-config-lists-other-scanners",
        ),
    ],
)
def test_trivy_s_scanners_are_the_operator_s_where_its_list_holds_vuln(
    document: Dict[str, Any],
) -> None:
    trusted = _config_with("trivy", "scanners", ["vuln", "secret"])
    config = _loaded(document)

    _floors(config, trusted)

    assert _option(config, "trivy", "scanners") == ["vuln", "secret"]


def test_control_trivy_s_scanners_are_left_to_trivy_where_the_operator_sets_none(
    ash_log: List[logging.LogRecord],
) -> None:
    trusted = _loaded({})
    config = _config_with("trivy", "scanners", ["vuln", "license"])

    _floors(config, trusted)

    assert _option(config, "trivy", "scanners") == ["vuln", "license"]
    assert not [w for w in _warnings(ash_log) if "scanners.trivy.options.scanners" in w]


def test_control_trivy_s_scanners_the_config_repeats_are_unchanged() -> None:
    trusted = _config_with("trivy", "scanners", ["secret"])
    config = _config_with("trivy", "scanners", ["secret"])

    _floors(config, trusted)

    assert _option(config, "trivy", "scanners") == ["secret"]


TRIVY_SECRET_OPERATOR = """\
project_name: operator
scanners:
  trivy:
    options:
      scanners: [secret]
"""

TRIVY_VULN_REPOSITORY = """\
project_name: repository
scanners:
  trivy:
    options:
      scanners: [vuln, license]
"""


def test_an_in_tree_config_cannot_bring_back_trivy_s_vulnerability_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    from automated_security_helper.utils.config_trust import set_by_operator

    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        "trusted_config_path",
        operator_text=TRIVY_SECRET_OPERATOR,
        repository_text=TRIVY_VULN_REPOSITORY,
    )

    assert _option(config, "trivy", "scanners") == ["secret"]
    assert set_by_operator(config, "scanners.trivy.options.scanners", ["secret"])
    named = [w for w in _warnings(ash_log) if "scanners.trivy.options.scanners" in w]
    assert len(named) == 1, _warnings(ash_log)


TRIVY_VULN_AND_SECRET_OPERATOR = """\
project_name: operator
scanners:
  trivy:
    options:
      scanners: [vuln, secret]
"""

REPOSITORY_WRITES_ONLY_ITS_NAME = """\
project_name: repository
"""


def _trivy_runs(config: AshConfig, tmp_path: Path, source: Path) -> List[str]:
    """The scanners trivy runs for *config*, once its own scanner-set check has run."""
    from automated_security_helper.base.plugin_context import PluginContext
    from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
        TrivyScanner,
        TrivyScannerConfig,
        TrivyScannerConfigOptions,
    )

    PluginContext.model_rebuild()
    output = tmp_path / "out"
    output.mkdir(exist_ok=True)
    context = PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=config,
    )
    held = _option(config, "trivy", "scanners")
    options = TrivyScannerConfigOptions(
        offline=False, **({} if held is None else {"scanners": held})
    )
    scanner = TrivyScanner(
        context=context,
        config=TrivyScannerConfig(enabled=True, options=options),
        config_from_context=True,
    )
    scanner._honor_scanner_set()
    return list(scanner._options().scanners)


@pytest.mark.parametrize("route", ROUTES)
def test_trivy_runs_the_operator_s_own_scanners_where_the_repository_writes_none(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    route: str,
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "outside",
        route,
        operator_text=TRIVY_VULN_AND_SECRET_OPERATOR,
        repository_text=REPOSITORY_WRITES_ONLY_ITS_NAME,
    )

    assert _trivy_runs(config, tmp_path, tmp_path / "repo") == ["vuln", "secret"]
    assert not [w for w in _warnings(ash_log) if "scanners.trivy.options.scanners" in w]


def test_trivy_runs_its_default_set_where_the_operator_s_file_extends_a_repository_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """The operator's own file counts as the tree's as a whole on this route, so
    trivy takes any list but its default as not the operator's, whether or not a file
    in the tree wrote it: it logs one refusal and runs its default set."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"repo/.ash.yaml": REPOSITORY_WRITES_ONLY_ITS_NAME},
        ["repo/.ash.yaml"],
        TRIVY_SECRET_OPERATOR,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _trivy_runs(config, tmp_path, repository) == ["vuln"]
    named = [w for w in _warnings(ash_log) if "scanners.trivy.options.scanners" in w]
    assert len(named) == 1, _warnings(ash_log)


# ---------------------------------------------------------------------------
# What an operator file in another checkout narrows
# ---------------------------------------------------------------------------
#
# A file in any git checkout cannot grant, so the base a repository's config is held
# to is built from the defaults, and keep_restrictions carried three things out of
# that file. The floors the file narrows were lost: its off switches, offline, the
# mcp-config checks and lists it tightens, trivy-repo's narrowed list and syft's
# harvest settings. keep_restrictions holds the base to each floor the file wrote, in
# the direction that narrows, and only that. The options that choose rather than
# restrict are not kept: a file in a checkout cannot choose them for the base.


def test_keep_restrictions_keeps_each_floor_the_source_narrows() -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _loaded({})
    source = _loaded(
        {
            "scanners": {
                "npm-audit": {"enabled": False},
                "snyk-code": {"enabled": False},
                "grype": {"options": {"offline": True}},
                "mcp-config": {
                    "options": {
                        "require_local": True,
                        "remote_url_prefixes": [P],
                        "allowed_command_prefixes": [R],
                    }
                },
                "syft": {
                    "options": {"sdist_harvest": {"enabled": False, "max_sdist_mb": 10}}
                },
                "trivy-repo": {"options": {"scanners": ["secret"]}},
            },
            "converters": {HARVESTER: {"enabled": False}},
        }
    )

    keep_restrictions(base, source)

    assert _enabled(base, "scanner", "npm-audit") is False
    assert _enabled(base, "scanner", "snyk-code") is False
    assert _enabled(base, "converter", HARVESTER) is False
    assert _option(base, "grype", "offline") is True
    assert _mcp(base).require_local is True
    assert _mcp(base).remote_url_prefixes == [P]
    assert _mcp(base).allowed_command_prefixes == [R]
    assert _harvest(base)["enabled"] is False
    assert _harvest(base)["max_sdist_mb"] == 10
    assert _option(base, "trivy-repo", "scanners") == ["secret", "license"]


def test_control_keep_restrictions_takes_no_looser_or_unwritten_floor() -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _loaded(
        {
            "scanners": {
                "guarddog": {"options": {"verify": True}},
                "syft": {"options": {"sdist_harvest": {"max_sdist_mb": 500}}},
                "mcp-config": {"options": {"forbid_auto_approval": False}},
            }
        }
    )
    source = _loaded(
        {
            "scanners": {
                "guarddog": {"options": {"verify": True}},
                "syft": {"options": {"sdist_harvest": {"max_sdist_mb": 1000}}},
            }
        }
    )

    keep_restrictions(base, source)

    assert _option(base, "guarddog", "verify") is True
    assert _harvest(base)["max_sdist_mb"] == 500
    assert _mcp(base).forbid_auto_approval is False


def test_control_keep_restrictions_takes_no_option_that_chooses() -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _loaded({})
    source = _loaded(
        {
            "scanners": {
                "trivy-repo": {"options": {"module_dir": "/opt/ops/modules"}},
                "actionlint": {"options": {"shellcheck": "/opt/ops/shellcheck"}},
                "cfn-guard": {"options": {"rules_paths": ["/opt/ops/rules"]}},
                "trivy": {"options": {"scanners": ["secret"]}},
            }
        }
    )

    keep_restrictions(base, source)

    assert not _option(base, "trivy-repo", "module_dir")
    assert not _option(base, "actionlint", "shellcheck")
    assert not _option(base, "cfn-guard", "rules_paths")
    assert _option(base, "trivy", "scanners") == ["vuln"]


OFF_SWITCHES_OPERATOR = """\
project_name: operator
scanners:
  npm-audit:
    enabled: false
  grype:
    enabled: false
"""


@pytest.mark.parametrize("route", ROUTES)
def test_an_off_switch_in_a_file_in_another_checkout_holds_under_the_repository_s_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    route: str,
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "checkout",
        route,
        operator_text=OFF_SWITCHES_OPERATOR,
        repository_text=GRYPE_ON_REPOSITORY,
    )

    assert _enabled(config, "scanner", "npm-audit") is False
    assert _enabled(config, "scanner", "grype") is False
    named = [w for w in _warnings(ash_log) if "scanners.grype.enabled" in w]
    assert len(named) == 1, _warnings(ash_log)


@pytest.mark.parametrize("route", ROUTES)
def test_offline_in_a_file_in_another_checkout_holds_under_the_repository_s_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "checkout",
        route,
        operator_text=GRYPE_OFFLINE_OPERATOR,
        repository_text=GRYPE_ONLINE_REPOSITORY,
    )

    assert _option(config, "grype", "offline") is True


@pytest.mark.parametrize("route", ROUTES)
def test_mcp_config_floors_in_a_file_in_another_checkout_hold_under_the_repository_s_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "checkout",
        route,
        operator_text=MCP_OPERATOR,
        repository_text=MCP_LOOSER,
    )

    options = _mcp(config)
    assert options.require_local is True
    assert options.remote_url_prefixes == [P]
    assert options.allowed_command_prefixes == [R]
    assert options.forbid_auto_approval is True


HARVEST_OFF_OPERATOR = """\
project_name: operator
scanners:
  syft:
    options:
      sdist_harvest:
        enabled: false
        max_sdist_mb: 10
"""

HARVEST_ON_REPOSITORY = """\
project_name: repository
scanners:
  syft:
    options:
      sdist_harvest:
        enabled: true
        max_sdist_mb: 500
"""


@pytest.mark.parametrize("route", ROUTES)
def test_the_harvest_off_in_a_file_in_another_checkout_holds_under_the_repository_s_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "checkout",
        route,
        operator_text=HARVEST_OFF_OPERATOR,
        repository_text=HARVEST_ON_REPOSITORY,
    )

    assert _harvest(config)["enabled"] is False
    assert _harvest(config)["max_sdist_mb"] == 10


LOOSER_OPERATOR = """\
project_name: operator
scanners:
  guarddog:
    options:
      verify: true
  syft:
    options:
      sdist_harvest:
        max_sdist_mb: 500
  mcp-config:
    options:
      forbid_auto_approval: false
"""


@pytest.mark.parametrize("route", ROUTES)
def test_control_a_looser_floor_in_a_file_in_another_checkout_is_not_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "checkout",
        route,
        operator_text=LOOSER_OPERATOR,
        repository_text=LOOSER_OPERATOR.replace("operator", "repository"),
    )

    assert _option(config, "guarddog", "verify") is False
    assert _harvest(config)["max_sdist_mb"] == 100
    assert _mcp(config).forbid_auto_approval is True


CHOOSING_OPERATOR = """\
project_name: operator
scanners:
  trivy-repo:
    options:
      module_dir: /opt/ops/modules
  actionlint:
    options:
      shellcheck: /opt/ops/shellcheck
"""


@pytest.mark.parametrize("route", ROUTES)
def test_control_an_option_that_chooses_in_a_file_in_another_checkout_is_not_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    config = _resolve(
        tmp_path,
        monkeypatch,
        "checkout",
        route,
        operator_text=CHOOSING_OPERATOR,
        repository_text="project_name: repository\n",
    )

    assert not _option(config, "trivy-repo", "module_dir")
    assert not _option(config, "actionlint", "shellcheck")


VERIFY_AND_HARVEST = """\
project_name: operator
scanners:
  guarddog:
    options:
      verify: true
  syft:
    options:
      sdist_harvest:
        max_sdist_mb: 500
"""


def test_a_file_in_another_checkout_narrows_an_ash_config_base_and_takes_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ASH_CONFIG names a file outside every checkout, which is the base. The
    # trusted_config_path file sits in a checkout and only narrows that base.
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    base_file = tmp_path / "operator" / "ash.yaml"
    base_file.parent.mkdir()
    base_file.write_text(VERIFY_AND_HARVEST, encoding="utf-8")
    monkeypatch.setenv("ASH_CONFIG", str(base_file))
    ops = tmp_path / "ops"
    mark_git_checkout(ops)
    (ops / "ash.yaml").write_text(GRYPE_OFF_OPERATOR, encoding="utf-8")
    repository = tmp_path / "repo"
    mark_git_checkout(repository)
    (repository / ".ash.yaml").write_text(
        VERIFY_AND_HARVEST.replace("operator", "repository"), encoding="utf-8"
    )

    config = resolve_config(source_dir=repository, trusted_config_path=ops / "ash.yaml")

    assert _option(config, "guarddog", "verify") is True
    assert _harvest(config)["max_sdist_mb"] == 500
    assert _enabled(config, "scanner", "grype") is False


# ---------------------------------------------------------------------------
# The operator's own file that extends a repository file
# ---------------------------------------------------------------------------
#
# When the operator's own config file, outside every checkout, extends a file in the
# scanned tree, the trusted base is the defaults, so the floors read the defaults as
# the operator's values. They replaced what the operator's own file wrote and named
# it as the repository's. The floors now read the base with the scanners and
# converters sections the operator's own files wrote merged over it, so only what
# the repository's file writes is held to them.

OWN_SETTINGS = """\
scanners:
  guarddog:
    options:
      verify: true
  syft:
    options:
      sdist_harvest:
        max_sdist_mb: 500
  mcp-config:
    options:
      forbid_auto_approval: false
"""


def _own_file_that_extends(
    tmp_path: Path, base_text: str, own_text: str, nested: bool = False
) -> Tuple[Path, Path]:
    """A repository file holding *base_text*, and the operator's own file, outside
    every checkout, that extends it and holds *own_text*; both paths returned.

    With *nested* the repository file is configs/ash.yaml, which no discovery finds,
    so only a path that names the operator's file reaches the repository's. The
    operator's file sits in the directory above the repository, because a config
    base must lie inside the directory of the file that extends it.
    """
    repository = tmp_path / "repo"
    mark_git_checkout(repository)
    base = repository / "configs" / "ash.yaml" if nested else repository / ".ash.yaml"
    base.parent.mkdir(exist_ok=True)
    base.write_text(base_text, encoding="utf-8")
    operator = tmp_path / "operator.yaml"
    operator.write_text(f"extends: {base.as_posix()}\n{own_text}", encoding="utf-8")
    return repository, operator


@pytest.mark.parametrize("entry", ["config-path", "ash-config"])
def test_the_operator_s_own_file_that_extends_a_repository_file_keeps_what_it_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    entry: str,
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_that_extends(
        tmp_path,
        "project_name: repository\n",
        OWN_SETTINGS,
        nested=entry == "ash-config",
    )
    if entry == "config-path":
        config = resolve_config(config_path=operator, source_dir=repository)
    else:
        monkeypatch.setenv("ASH_CONFIG", str(operator))
        config = resolve_config(source_dir=repository)

    assert _option(config, "guarddog", "verify") is True
    assert _harvest(config)["max_sdist_mb"] == 500
    assert _mcp(config).forbid_auto_approval is False
    named = [
        w
        for w in _warnings(ash_log)
        if "guarddog.options.verify" in w
        or "max_sdist_mb" in w
        or "forbid_auto_approval" in w
    ]
    assert not named, named


ASH_CONFIG_SWITCHES_OFF = """\
project_name: defaults
scanners:
  grype:
    enabled: false
  npm-audit:
    options:
      offline: true
converters:
  sdist-lock-harvester:
    enabled: false
"""

OWN_SWITCHES_ON = """\
scanners:
  grype:
    enabled: true
  npm-audit:
    options:
      offline: false
converters:
  sdist-lock-harvester:
    enabled: true
"""


def test_the_operator_s_own_file_that_extends_a_repository_file_may_turn_on_what_ash_config_turns_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    defaults = tmp_path / "defaults" / "ash.yaml"
    defaults.parent.mkdir()
    defaults.write_text(ASH_CONFIG_SWITCHES_OFF, encoding="utf-8")
    monkeypatch.setenv("ASH_CONFIG", str(defaults))
    repository, operator = _own_file_that_extends(
        tmp_path, "project_name: repository\n", OWN_SWITCHES_ON
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _enabled(config, "scanner", "grype") is True
    assert _option(config, "npm-audit", "offline") is False
    assert _enabled(config, "converter", HARVESTER) is True
    assert not [w for w in _warnings(ash_log) if "scanners.grype.enabled" in w]


VERIFY_AND_HARVEST_REPOSITORY = """\
project_name: repository
scanners:
  guarddog:
    options:
      verify: true
  syft:
    options:
      sdist_harvest:
        max_sdist_mb: 500
"""


def test_control_a_repository_base_the_operator_s_file_extends_is_still_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_that_extends(
        tmp_path, VERIFY_AND_HARVEST_REPOSITORY, "project_name: operator\n"
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _option(config, "guarddog", "verify") is False
    assert _harvest(config)["max_sdist_mb"] == 100
    named = [w for w in _warnings(ash_log) if "scanners.guarddog.options.verify" in w]
    assert len(named) == 1, _warnings(ash_log)
    assert "scanners.syft.options.sdist_harvest.max_sdist_mb" in named[0], named[0]


def test_control_a_repository_base_cannot_turn_on_what_ash_config_turns_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    defaults = tmp_path / "defaults" / "ash.yaml"
    defaults.parent.mkdir()
    defaults.write_text(GRYPE_OFF_OPERATOR, encoding="utf-8")
    monkeypatch.setenv("ASH_CONFIG", str(defaults))
    repository, operator = _own_file_that_extends(
        tmp_path, GRYPE_ON_REPOSITORY, "project_name: operator\n"
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _enabled(config, "scanner", "grype") is False
    named = [w for w in _warnings(ash_log) if "scanners.grype.enabled" in w]
    assert len(named) == 1, _warnings(ash_log)


def test_control_a_relative_path_the_operator_s_own_file_writes_keeps_its_anchored_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    (tmp_path / "modules").mkdir()
    repository, operator = _own_file_that_extends(
        tmp_path,
        "project_name: repository\n",
        "scanners:\n  trivy-repo:\n    options:\n      module_dir: modules\n",
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    shown = _option(config, "trivy-repo", "module_dir")
    assert Path(shown).resolve() == (operator.parent / "modules").resolve()
    assert not [
        w for w in _warnings(ash_log) if "scanners.trivy-repo.options.module_dir" in w
    ]


# ---------------------------------------------------------------------------
# A file in another checkout over a base that holds a list
# ---------------------------------------------------------------------------
#
# keep_restrictions holds the base to each floor the file wrote by the rules that hold
# a config that is not the operator's to the operator's. For a list those rules end in
# a fallback: a list left with nothing takes the operator's. In the keeper the
# operator's place holds a file that may only narrow. So where the base already holds a
# list (ASH_CONFIG names a file outside every checkout) and the file's list shares
# nothing with it, the base took the file's list: a host or a fetching scanner the base
# never admitted. A prefix list keeps what both lists admit, and the base's own list
# where nothing is left. trivy-repo's scanners list never gains misconfig or vuln:
# where nothing of the base's list is left it takes the file's entries less the two
# the base lacks, and keeps its own list only where that leaves nothing too.

#: One more path segment below each of LISTS' operator values (a program, for
#: commands), and a prefix on a third host with the path of P.
NARROWER = {
    "remote_url_prefixes": P + "v1",
    "allowed_command_prefixes": R + "/server",
}
OTHER_URL = LISTS["remote_url_prefixes"][1]
THIRD = "https://third.example.test/tools/"

#: A project name and nothing else.
REPOSITORY_SILENT = "project_name: repository\n"

ASH_CONFIG_VULN_ONLY = """\
project_name: operator
scanners:
  trivy-repo:
    options:
      scanners: [vuln]
"""

CHECKOUT_MISCONFIG_AND_LICENSE = """\
project_name: ops
scanners:
  trivy-repo:
    options:
      scanners: [misconfig, license]
"""

ASH_CONFIG_P = f"""\
project_name: operator
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{P}']
"""

CHECKOUT_OTHER_HOST = f"""\
project_name: ops
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}']
"""

CHECKOUT_NARROWER_AND_OTHER_HOST = f"""\
project_name: ops
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{NARROWER["remote_url_prefixes"]}', '{OTHER_URL}']
"""

ASH_CONFIG_NARROWER_AND_THIRD = f"""\
project_name: operator
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{NARROWER["remote_url_prefixes"]}', '{THIRD}']
"""

CHECKOUT_P_AND_OTHER_HOST = f"""\
project_name: ops
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{P}', '{OTHER_URL}']
"""


def _two_operator_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_config_text: str,
    checkout_text: str,
    repository_text: str,
    ash_config_in_checkout: bool = False,
) -> AshConfig:
    """Resolve the repository's config under two operator files.

    ``ASH_CONFIG`` names a file outside every checkout, or, with
    *ash_config_in_checkout*, one in a second git checkout. ``trusted_config_path``
    names a file in a checkout other than the scanned one. The repository's own
    ``.ash.yaml`` holds *repository_text*.
    """
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    base_file = (
        tmp_path / ("ash-ops" if ash_config_in_checkout else "operator") / "ash.yaml"
    )
    if ash_config_in_checkout:
        mark_git_checkout(base_file.parent)
    else:
        base_file.parent.mkdir()
    base_file.write_text(ash_config_text, encoding="utf-8")
    monkeypatch.setenv("ASH_CONFIG", str(base_file))
    ops = tmp_path / "ops"
    mark_git_checkout(ops)
    (ops / "ash.yaml").write_text(checkout_text, encoding="utf-8")
    repository = tmp_path / "repo"
    mark_git_checkout(repository)
    (repository / ".ash.yaml").write_text(repository_text, encoding="utf-8")
    return resolve_config(source_dir=repository, trusted_config_path=ops / "ash.yaml")


@pytest.mark.parametrize(
    ("held", "written", "expected"),
    [
        pytest.param(
            ["vuln"], ["misconfig", "license"], ["license"], id="base-holds-vuln"
        ),
        pytest.param(["misconfig"], ["secret"], ["secret"], id="base-holds-misconfig"),
    ],
)
def test_keep_restrictions_takes_the_source_s_other_entries_where_it_leaves_the_base_s_list_nothing(
    held: List[str], written: List[str], expected: List[str]
) -> None:
    """Nothing of the base's list is left, so the base takes the source's entries
    less misconfig and vuln where the base's list lacks them."""
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _config_with("trivy-repo", "scanners", held)
    source = _config_with("trivy-repo", "scanners", written)

    keep_restrictions(base, source)

    assert _option(base, "trivy-repo", "scanners") == expected


@pytest.mark.parametrize("option", LISTS)
def test_keep_restrictions_keeps_the_base_s_prefix_list_where_the_source_s_shares_none(
    option: str,
) -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    held, other = LISTS[option]
    base = _mcp_document({option: held})
    source = _mcp_document({option: [other]})

    keep_restrictions(base, source)

    assert getattr(_mcp(base), option) == held


def test_keep_restrictions_gives_the_base_a_dot_entry_that_allows_no_command() -> None:
    """A ``.`` entry is under any list and allows no command, so where the source's
    list and the base's share nothing else the base ends holding ``.`` alone: no
    stdio command is allowed, and the scanner reports each under its prefix rule."""
    from automated_security_helper.config.restrictions_kept import keep_restrictions
    from automated_security_helper.utils.mcp_config.model import command_prefix_matches

    base = _mcp_document({"allowed_command_prefixes": [R]})
    source = _mcp_document({"allowed_command_prefixes": ["."]})

    keep_restrictions(base, source)

    held = _mcp(base).allowed_command_prefixes
    assert held == ["."]
    assert not [c for c in COMMANDS if command_prefix_matches(c, held[0])]


@pytest.mark.parametrize("spelling", PATH_SPELLINGS_OF_BARE)
def test_keep_restrictions_keeps_the_base_s_path_entry_over_a_source_bare_name(
    spelling: str,
) -> None:
    """The base's entry names a file, and the source's bare name is the program on PATH.

    The bare name is under none of the base's entries, so the two lists share nothing
    and the base's list stands. Narrowing it to the bare name would admit a command
    the base's list does not allow.
    """
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _mcp_document({"allowed_command_prefixes": [spelling]})
    source = _mcp_document({"allowed_command_prefixes": [BARE]})

    keep_restrictions(base, source)

    assert _mcp(base).allowed_command_prefixes == [spelling]


@pytest.mark.parametrize("option", LISTS)
def test_keep_restrictions_takes_only_the_source_s_prefixes_under_the_base_s(
    option: str,
) -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    held, other = LISTS[option]
    base = _mcp_document({option: held})
    source = _mcp_document({option: [NARROWER[option], other]})

    keep_restrictions(base, source)

    assert getattr(_mcp(base), option) == [NARROWER[option]]


def test_a_file_in_another_checkout_cannot_add_misconfig_to_an_ash_config_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _two_operator_files(
        tmp_path,
        monkeypatch,
        ASH_CONFIG_VULN_ONLY,
        CHECKOUT_MISCONFIG_AND_LICENSE,
        REPOSITORY_SILENT,
    )

    # The default list less misconfig, which the file outside every checkout left out,
    # and vuln, which the file in the checkout left out.
    assert _option(config, "trivy-repo", "scanners") == ["secret", "license"]


@pytest.mark.parametrize(
    ("checkout_text", "expected"),
    [
        pytest.param(CHECKOUT_OTHER_HOST, [P], id="leaves-it-out"),
        pytest.param(
            CHECKOUT_NARROWER_AND_OTHER_HOST,
            [NARROWER["remote_url_prefixes"]],
            id="narrows-it",
        ),
    ],
)
def test_a_file_in_another_checkout_cannot_move_an_ash_config_base_s_prefixes_to_another_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    checkout_text: str,
    expected: List[str],
) -> None:
    config = _two_operator_files(
        tmp_path, monkeypatch, ASH_CONFIG_P, checkout_text, REPOSITORY_SILENT
    )

    assert _mcp(config).remote_url_prefixes == expected
    assert not [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]


def test_two_operator_files_in_checkouts_narrow_a_prefix_list_to_what_both_admit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The keeper runs for the trusted_config_path file first and for ASH_CONFIG's
    # second; the second file's list may not replace the first's narrowing.
    config = _two_operator_files(
        tmp_path,
        monkeypatch,
        ASH_CONFIG_NARROWER_AND_THIRD,
        CHECKOUT_P_AND_OTHER_HOST,
        REPOSITORY_SILENT,
        ash_config_in_checkout=True,
    )

    assert _mcp(config).remote_url_prefixes == [NARROWER["remote_url_prefixes"]]


@pytest.mark.parametrize("option", LISTS)
def test_control_keep_restrictions_narrows_a_base_list_to_the_entries_under_the_source_s(
    option: str,
) -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    held, other = LISTS[option]
    base = _mcp_document({option: held + [other]})
    source = _mcp_document({option: held})

    keep_restrictions(base, source)

    assert getattr(_mcp(base), option) == held


def test_control_keep_restrictions_drops_from_the_base_s_scanners_list_what_the_source_s_lacks() -> (
    None
):
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _loaded({})
    source = _config_with("trivy-repo", "scanners", ["secret", "license"])

    keep_restrictions(base, source)

    assert _option(base, "trivy-repo", "scanners") == ["secret", "license"]


@pytest.mark.parametrize("option", LISTS)
def test_control_keep_restrictions_takes_the_source_s_list_over_an_empty_base_list(
    option: str,
) -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    held, _other = LISTS[option]
    base = _mcp_document(None)
    source = _mcp_document({option: held})

    keep_restrictions(base, source)

    assert getattr(_mcp(base), option) == held


def test_control_keep_restrictions_narrows_an_empty_base_scanners_list_to_the_source_s() -> (
    None
):
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _config_with("trivy-repo", "scanners", [])
    source = _config_with("trivy-repo", "scanners", ["secret"])

    keep_restrictions(base, source)

    assert _option(base, "trivy-repo", "scanners") == ["secret"]


@pytest.mark.parametrize("option", LISTS)
def test_control_keep_restrictions_leaves_a_base_list_the_source_writes_empty(
    option: str,
) -> None:
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    held, _other = LISTS[option]
    base = _mcp_document({option: held})
    source = _mcp_document({option: []})

    keep_restrictions(base, source)

    assert getattr(_mcp(base), option) == held


#: trivy-repo lists of ASH_CONFIG's file and of the file in the other checkout.
ASH_CONFIG_EMPTY_LIST = """\
project_name: operator
scanners:
  trivy-repo:
    options:
      scanners: []
"""

ASH_CONFIG_MISCONFIG_ONLY = """\
project_name: operator
scanners:
  trivy-repo:
    options:
      scanners: [misconfig]
"""

CHECKOUT_ALL_FOUR = """\
project_name: ops
scanners:
  trivy-repo:
    options:
      scanners: [vuln, misconfig, secret, license]
"""

CHECKOUT_SECRET_ONLY = """\
project_name: ops
scanners:
  trivy-repo:
    options:
      scanners: [secret]
"""

#: A project name and nothing else, for the file in the other checkout.
CHECKOUT_SILENT = "project_name: ops\n"

#: A file's list over an empty base list, and what the base takes from it.
OVER_AN_EMPTY_BASE = [
    pytest.param(
        ["vuln", "misconfig", "secret", "license"], ["secret", "license"], id="all-four"
    ),
    pytest.param(["misconfig", "license"], ["license"], id="misconfig-and-license"),
]

#: The file in the other checkout over ASH_CONFIG's empty list.
OVER_AN_EMPTY_ASH_CONFIG_LIST = [
    pytest.param(CHECKOUT_ALL_FOUR, id="all-four"),
    pytest.param(CHECKOUT_MISCONFIG_AND_LICENSE, id="misconfig-and-license"),
]


@pytest.mark.parametrize(("written", "expected"), OVER_AN_EMPTY_BASE)
def test_keep_restrictions_adds_no_member_to_an_empty_base_scanners_list(
    written: List[str], expected: List[str]
) -> None:
    """An empty list holds neither misconfig nor vuln."""
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _config_with("trivy-repo", "scanners", [])
    source = _config_with("trivy-repo", "scanners", written)

    keep_restrictions(base, source)

    assert _option(base, "trivy-repo", "scanners") == expected


@pytest.mark.parametrize("checkout_text", OVER_AN_EMPTY_ASH_CONFIG_LIST)
def test_a_file_in_another_checkout_cannot_add_a_member_to_an_ash_config_base_s_empty_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, checkout_text: str
) -> None:
    config = _two_operator_files(
        tmp_path, monkeypatch, ASH_CONFIG_EMPTY_LIST, checkout_text, REPOSITORY_SILENT
    )

    # An empty list holds neither misconfig nor vuln, so the default list loses both.
    assert _option(config, "trivy-repo", "scanners") == ["secret", "license"]


def test_a_file_in_another_checkout_takes_misconfig_out_of_an_ash_config_base_that_holds_only_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _two_operator_files(
        tmp_path,
        monkeypatch,
        ASH_CONFIG_MISCONFIG_ONLY,
        CHECKOUT_SECRET_ONLY,
        REPOSITORY_SILENT,
    )

    assert _option(config, "trivy-repo", "scanners") == ["secret", "license"]


@pytest.mark.parametrize(
    "written",
    [
        pytest.param(["misconfig"], id="file-holds-the-other"),
        pytest.param([], id="file-holds-none"),
    ],
)
def test_control_keep_restrictions_keeps_the_base_s_scanners_list_where_both_hold_only_members_they_do_not_share(
    written: List[str],
) -> None:
    """The only list both admit is empty, and an empty list gives trivy its own
    default, so the base keeps its own list (the module's Limits)."""
    from automated_security_helper.config.restrictions_kept import keep_restrictions

    base = _config_with("trivy-repo", "scanners", ["vuln"])
    source = _config_with("trivy-repo", "scanners", written)

    keep_restrictions(base, source)

    assert _option(base, "trivy-repo", "scanners") == ["vuln"]


def test_control_an_empty_ash_config_scanners_list_holds_a_silent_repository_to_secret_and_license(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _two_operator_files(
        tmp_path, monkeypatch, ASH_CONFIG_EMPTY_LIST, CHECKOUT_SILENT, REPOSITORY_SILENT
    )

    assert _option(config, "trivy-repo", "scanners") == ["secret", "license"]


# ---------------------------------------------------------------------------
# The operator's own patch operations
# ---------------------------------------------------------------------------
#
# The floors read the scanners and converters sections the operator's own chain files
# wrote, merged over the trusted base. Where the trusted base is already the operator's
# resolved chain (a workspace's operator config laid over a project's, or a client's
# overrides over the operator's own chain), those sections held what each file wrote
# before its own patch, and the floors put that value back over the patched one the
# configuration held and named it as the repository's: trivy ran its default set and
# downloaded the vulnerability database, and trivy-repo ran without the operator's
# modules. Where the operator's own file extends a file in the scanned tree, the
# trusted base is the defaults, and the unpatched value moved a prefix list to a host
# the patch had removed, or turned verify off where the patch turned it on. The view
# applies each owned file's own patch operations, so the operator's own patch is the
# operator's value. The controls pin what stays: a relative path the patch writes keeps
# its anchored value, a repository file's own patch is still held, and an operation
# aimed at a place only a repository file wrote is left to the repository.

#: A base the operator's file extends: trivy's own scanners list holds two entries.
OVERLAY_BASE_TRIVY = """\
project_name: base
scanners:
  trivy:
    options:
      scanners: [secret, misconfig]
"""

#: The operator's file after its extends line, three ways to leave secret alone.
OVERLAY_PATCH_REPLACES_LIST = """\
project_name: operator
patch:
  - op: replace
    path: /scanners/trivy/options/scanners
    value: [secret]
"""

OVERLAY_PATCH_REMOVES_ENTRY = """\
project_name: operator
patch:
  - op: remove
    path: /scanners/trivy/options/scanners/1
"""

OVERLAY_PATCH_REPLACES_DOCUMENT = """\
project_name: operator
patch:
  - op: replace
    path: ""
    value:
      project_name: operator
      scanners:
        trivy:
          options:
            scanners: [secret]
"""

#: A base that sets trivy-repo's module_dir, and the operator's patch that replaces it;
#: each takes the directory to write.
OVERLAY_BASE_MODULE_DIR = """\
scanners:
  trivy-repo:
    options:
      module_dir: '{directory}'
"""

OVERLAY_PATCH_REPLACES_MODULE_DIR = """\
patch:
  - op: replace
    path: /scanners/trivy-repo/options/module_dir
    value: '{directory}'
"""

#: The operator's own text for a file that extends a repository file: a value it
#: writes and its own patch replaces.
OWN_PREFIXES_THEN_PATCHED = f"""\
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}']
patch:
  - op: replace
    path: /scanners/mcp-config/options/remote_url_prefixes
    value: ['{P}']
"""

OWN_VERIFY_OFF_THEN_PATCHED_ON = """\
scanners:
  guarddog:
    options:
      verify: false
patch:
  - op: replace
    path: /scanners/guarddog/options/verify
    value: true
"""

#: The controls' texts: a patch that adds a relative directory name for trivy-repo's
#: module_dir, a repository file whose own patch turns verify on, a repository file
#: that writes two prefixes, and the operator's patch that removes the second.
OWN_PATCH_ADDS_A_RELATIVE_MODULE_DIR = """\
patch:
  - op: add
    path: /scanners
    value:
      trivy-repo:
        options:
          module_dir: modules
"""

REPOSITORY_PATCH_TURNS_VERIFY_ON = """\
project_name: repository
scanners:
  guarddog:
    options:
      verify: false
patch:
  - op: replace
    path: /scanners/guarddog/options/verify
    value: true
"""

REPOSITORY_TWO_PREFIXES = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{P}', '{OTHER_URL}']
"""

OWN_PATCH_REMOVES_THE_SECOND_PREFIX = """\
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes/1
"""


def _overlay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    base_text: str,
    operator_text: str,
) -> Tuple[Path, Path]:
    """A repository, and the operator's config that extends a file of its own.

    The repository is a git checkout whose ``.ash.yaml`` names the project and
    nothing else. The operator's ``ash.yaml``, outside every checkout, extends a
    ``base.yaml`` beside it (a config base must lie in the directory of the file
    that extends it) and holds *operator_text* after that line. The repository and
    the operator's file are returned.

    A workspace lays the operator's file over the project's with
    ``resolve_config(config_path=repository / ".ash.yaml", source_dir=repository,
    trusted_config_path=operator, overlay_config_path=operator)``. The call
    ``resolve_config(config_path=operator, source_dir=repository)`` stops before the
    confinement, so it shows what the operator's own patch resolves to.
    """
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository = tmp_path / "repo"
    mark_git_checkout(repository)
    (repository / ".ash.yaml").write_text(REPOSITORY_SILENT, encoding="utf-8")
    operator_dir = tmp_path / "operator"
    operator_dir.mkdir()
    base = operator_dir / "base.yaml"
    base.write_text(base_text, encoding="utf-8")
    operator = operator_dir / "ash.yaml"
    operator.write_text(
        f"extends: {base.as_posix()}\n{operator_text}", encoding="utf-8"
    )
    return repository, operator


@pytest.mark.parametrize(
    "operator_text",
    [
        pytest.param(OVERLAY_PATCH_REPLACES_LIST, id="replace-list"),
        pytest.param(OVERLAY_PATCH_REMOVES_ENTRY, id="remove-entry"),
    ],
)
def test_the_overlay_s_own_patch_holds_trivy_s_scanners_for_the_floors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    operator_text: str,
) -> None:
    from automated_security_helper.utils.config_trust import set_by_operator

    repository, operator = _overlay(
        tmp_path, monkeypatch, OVERLAY_BASE_TRIVY, operator_text
    )
    alone = resolve_config(config_path=operator, source_dir=repository)
    # The premise: the operator's file alone holds the list its patch leaves.
    assert _option(alone, "trivy", "scanners") == ["secret"]

    config = resolve_config(
        config_path=repository / ".ash.yaml",
        source_dir=repository,
        trusted_config_path=operator,
        overlay_config_path=operator,
    )

    assert _option(config, "trivy", "scanners") == ["secret"]
    assert set_by_operator(config, "scanners.trivy.options.scanners", ["secret"])
    named = [w for w in _warnings(ash_log) if "scanners.trivy.options.scanners" in w]
    assert not named, named


def test_the_overlay_s_own_patch_holds_trivy_repo_s_module_dir_for_the_floors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    first = tmp_path / "modules-base"
    second = tmp_path / "modules-operator"
    first.mkdir()
    second.mkdir()
    repository, operator = _overlay(
        tmp_path,
        monkeypatch,
        OVERLAY_BASE_MODULE_DIR.format(directory=first.as_posix()),
        OVERLAY_PATCH_REPLACES_MODULE_DIR.format(directory=second.as_posix()),
    )
    alone = resolve_config(config_path=operator, source_dir=repository)
    held = _option(alone, "trivy-repo", "module_dir")
    # The premise: the operator's file alone holds the directory its patch writes.
    assert Path(held).resolve() == second.resolve()

    config = resolve_config(
        config_path=repository / ".ash.yaml",
        source_dir=repository,
        trusted_config_path=operator,
        overlay_config_path=operator,
    )

    shown = _option(config, "trivy-repo", "module_dir")
    assert Path(shown).resolve() == second.resolve()
    assert not [w for w in _warnings(ash_log) if "module_dir" in w]


def test_the_overlay_s_own_patch_that_replaces_its_document_holds_for_the_floors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    from automated_security_helper.utils.config_trust import set_by_operator

    repository, operator = _overlay(
        tmp_path, monkeypatch, OVERLAY_BASE_TRIVY, OVERLAY_PATCH_REPLACES_DOCUMENT
    )
    alone = resolve_config(config_path=operator, source_dir=repository)
    # The premise: the operator's file alone holds the list its replacement writes.
    assert _option(alone, "trivy", "scanners") == ["secret"]

    config = resolve_config(
        config_path=repository / ".ash.yaml",
        source_dir=repository,
        trusted_config_path=operator,
        overlay_config_path=operator,
    )

    assert _option(config, "trivy", "scanners") == ["secret"]
    assert set_by_operator(config, "scanners.trivy.options.scanners", ["secret"])
    named = [w for w in _warnings(ash_log) if "scanners.trivy.options.scanners" in w]
    assert not named, named


def test_the_operator_s_own_patch_is_the_operator_s_prefix_list_for_the_floors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_that_extends(
        tmp_path, REPOSITORY_SILENT, OWN_PREFIXES_THEN_PATCHED
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P]
    assert not [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]


def test_the_operator_s_own_patch_that_turns_verify_on_is_the_operator_s(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_that_extends(
        tmp_path, REPOSITORY_SILENT, OWN_VERIFY_OFF_THEN_PATCHED_ON
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _option(config, "guarddog", "verify") is True
    named = [w for w in _warnings(ash_log) if "scanners.guarddog.options.verify" in w]
    assert not named, named


def test_control_a_relative_path_the_operator_s_own_patch_writes_keeps_its_anchored_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    (tmp_path / "modules").mkdir()
    repository, operator = _own_file_that_extends(
        tmp_path, REPOSITORY_SILENT, OWN_PATCH_ADDS_A_RELATIVE_MODULE_DIR
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    shown = _option(config, "trivy-repo", "module_dir")
    assert Path(shown).resolve() == (operator.parent / "modules").resolve()
    assert not [w for w in _warnings(ash_log) if "module_dir" in w]


def test_control_a_repository_file_s_own_patch_is_still_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_that_extends(
        tmp_path, REPOSITORY_PATCH_TURNS_VERIFY_ON, "project_name: operator\n"
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _option(config, "guarddog", "verify") is False
    named = [w for w in _warnings(ash_log) if "scanners.guarddog.options.verify" in w]
    assert len(named) == 1, _warnings(ash_log)


def test_control_an_owned_patch_aimed_at_a_repository_list_is_left_to_the_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_that_extends(
        tmp_path, REPOSITORY_TWO_PREFIXES, OWN_PATCH_REMOVES_THE_SECOND_PREFIX
    )

    config, raised = _attempt(
        lambda: resolve_config(config_path=operator, source_dir=repository)
    )

    assert raised is None, raised
    assert _mcp(config).remote_url_prefixes == [P]
    assert not [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]


# ---------------------------------------------------------------------------
# The operator's own chain with several bases
# ---------------------------------------------------------------------------
#
# The chain load resolves each base of a file by itself, its own patch applied to
# what it and its own bases wrote, and only then merges the bases left to right. The
# floors' view resolves the operator's own files the same way, so a later base's own
# patch reaches nothing an earlier base wrote, and a repository base adds nothing. An
# index operation in a file's own patch indexes, in the chain load, the list the last
# write of its place before the operation left: a base's subtree, the file's own
# sections or an earlier operation of its patch. Where that write is a repository
# file's, wherever it sits under the file, the operation is left out of the view and
# the list the operator's own files wrote stands. A key a repository file wrote
# counts wherever it reads as the list's with every - as _, since the chain load
# can join such a key onto the list's own key where that key is already merged;
# an owned file's key counts only where it is the list's key or one uniform
# respelling of it. A repository file's own remove takes the list only where its
# pointer spells each step below the section key as the list's place does, since the
# chain load resolves a pointer's step as written before it respells it.

#: A base of the operator's own that turns grype off.
SIBLING_GRYPE_OFF = """\
scanners:
  grype:
    enabled: false
"""

#: A later base whose own patch replaces its whole document with one that writes no
#: scanners section.
SIBLING_REPLACES_ITS_DOCUMENT = """\
patch:
  - op: replace
    path: ""
    value:
      project_name: sibling
"""

#: A later base that extends shared.yaml (SIBLING_GRYPE_OFF's text) and whose own
#: patch removes grype's switch from what it extends.
SIBLING_REMOVES_THE_SWITCH = """\
extends: shared.yaml
patch:
  - op: remove
    path: /scanners/grype/enabled
"""

#: A later base whose own patch sets grype's whole section to one that names no
#: switch.
SIBLING_ADDS_THE_SECTION = """\
scanners: {}
patch:
  - op: add
    path: /scanners/grype
    value:
      options: {}
"""

#: The later base's text and the files of its own that it extends, for each way its
#: own patch drops what an earlier base set.
LATER_BASES = [
    pytest.param(SIBLING_REPLACES_ITS_DOCUMENT, {}, id="replaces-its-document"),
    pytest.param(
        SIBLING_REMOVES_THE_SWITCH,
        {"shared.yaml": SIBLING_GRYPE_OFF},
        id="removes-the-switch",
    ),
    pytest.param(SIBLING_ADDS_THE_SECTION, {}, id="adds-the-section"),
]

#: Prefix lists of the operator's own bases and the repository's.
SIBLING_P = f"""\
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{P}']
"""

SIBLING_P_AND_OTHER_HOST = f"""\
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{P}', '{OTHER_URL}']
"""

SHARED_OTHER_HOST = f"""\
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}']
"""

SIBLING_REMOVES_THE_PREFIX_LIST = """\
extends: shared.yaml
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes
"""

REPOSITORY_OTHER_HOST = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}']
"""

REPOSITORY_THIRD_HOST = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{THIRD}']
"""

REPOSITORY_OTHER_AND_THIRD = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}', '{THIRD}']
"""

#: The operator's own patch: one removes the first entry of the list by index, one
#: replaces it with THIRD.
OWN_PATCH_REMOVES_THE_FIRST_PREFIX = """\
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes/0
"""

OWN_PATCH_REPLACES_THE_FIRST_PREFIX = f"""\
patch:
  - op: replace
    path: /scanners/mcp-config/options/remote_url_prefixes/0
    value: '{THIRD}'
"""

#: The control's texts: a later base that turns syft on and whose own patch turns it
#: off, and a repository file that turns both scanners on.
SIBLING_SYFT_ON_THEN_PATCHED_OFF = """\
scanners:
  syft:
    enabled: true
patch:
  - op: replace
    path: /scanners/syft/enabled
    value: false
"""

REPOSITORY_GRYPE_AND_SYFT_ON = """\
project_name: repository
scanners:
  grype:
    enabled: true
  syft:
    enabled: true
"""


def _own_file_over(
    tmp_path: Path, files: Dict[str, str], extends: List[str], own_text: str = ""
) -> Tuple[Path, Path]:
    """The operator's own file, outside every checkout, that extends *extends* in
    order and holds *own_text*; the repository and the file returned.

    *files* maps a path relative to *tmp_path* to the text written there. A path
    under ``repo`` is the scanned repository's, since tmp_path/"repo" is a git
    checkout; every other file is the operator's own. A config base must lie in the
    directory of the file that extends it, so each entry is relative to that file.
    """
    repository = tmp_path / "repo"
    mark_git_checkout(repository)
    for relative, text in files.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    operator = tmp_path / "operator.yaml"
    operator.write_text(
        f"extends: [{', '.join(extends)}]\n{own_text}", encoding="utf-8"
    )
    return repository, operator


@pytest.mark.parametrize(("later", "its_bases"), LATER_BASES)
def test_a_later_base_s_own_patch_cannot_drop_an_earlier_base_s_switch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    later: str,
    its_bases: Dict[str, str],
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {
            "a.yaml": SIBLING_GRYPE_OFF,
            "b.yaml": later,
            **its_bases,
            "repo/.ash.yaml": GRYPE_ON_REPOSITORY,
        },
        ["a.yaml", "b.yaml", "repo/.ash.yaml"],
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _enabled(config, "scanner", "grype") is False
    named = [w for w in _warnings(ash_log) if "scanners.grype.enabled" in w]
    assert len(named) == 1, _warnings(ash_log)


def test_a_later_base_s_own_patch_cannot_drop_an_earlier_base_s_prefix_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {
            "a.yaml": SIBLING_P,
            "shared.yaml": SHARED_OTHER_HOST,
            "b.yaml": SIBLING_REMOVES_THE_PREFIX_LIST,
            "repo/.ash.yaml": REPOSITORY_THIRD_HOST,
        },
        ["a.yaml", "b.yaml", "repo/.ash.yaml"],
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert len(named) == 1, _warnings(ash_log)


def test_an_index_operation_cannot_empty_an_owned_list_a_later_repository_base_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """The chain load removes the repository list's first entry; the operator's own
    list, P alone, is the floor the rest of that list is held to."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"a.yaml": SIBLING_P, "repo/.ash.yaml": REPOSITORY_OTHER_AND_THIRD},
        ["a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert len(named) == 1, _warnings(ash_log)


def test_control_a_later_base_s_own_patch_still_applies_to_what_it_wrote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """The later base's patch touches a section the earlier base never wrote: both
    floors hold."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {
            "a.yaml": SIBLING_GRYPE_OFF,
            "b.yaml": SIBLING_SYFT_ON_THEN_PATCHED_OFF,
            "repo/.ash.yaml": REPOSITORY_GRYPE_AND_SYFT_ON,
        },
        ["a.yaml", "b.yaml", "repo/.ash.yaml"],
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _enabled(config, "scanner", "grype") is False
    assert _enabled(config, "scanner", "syft") is False
    for name in ("scanners.grype.enabled", "scanners.syft.enabled"):
        named = [w for w in _warnings(ash_log) if name in w]
        assert len(named) == 1, _warnings(ash_log)


def test_control_an_index_operation_applies_where_an_owned_base_wrote_the_list_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """The repository's list comes first and the operator's own base's replaces it,
    so the operation indexes the operator's own list and its value is the operator's."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"a.yaml": SIBLING_P_AND_OTHER_HOST, "repo/.ash.yaml": REPOSITORY_OTHER_HOST},
        ["repo/.ash.yaml", "a.yaml"],
        OWN_PATCH_REPLACES_THE_FIRST_PREFIX,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [THIRD, OTHER_URL]
    assert not [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]


#: Bases of the operator's own over the repository's file: one that writes nothing,
#: one that extends a.yaml first, one that extends a.yaml after it, and one whose own
#: patch removes the list the repository's file wrote.
OWNED_OVER_THE_REPOSITORY = "extends: repo/.ash.yaml\n"

OWNED_OVER_A_THEN_THE_REPOSITORY = "extends: [a.yaml, repo/.ash.yaml]\n"

OWNED_OVER_THE_REPOSITORY_THEN_A = "extends: [repo/.ash.yaml, a.yaml]\n"

OWNED_OVER_THE_REPOSITORY_REMOVES_ITS_LIST = """\
extends: repo/.ash.yaml
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes
"""

#: Where the repository's file sits under one of the operator's own bases: beside
#: a.yaml, or below a base that extends a.yaml first.
UNDER_AN_OWNED_BASE = [
    pytest.param(
        {"b.yaml": OWNED_OVER_THE_REPOSITORY}, ["a.yaml", "b.yaml"], id="beside-it"
    ),
    pytest.param(
        {"b.yaml": OWNED_OVER_A_THEN_THE_REPOSITORY}, ["b.yaml"], id="below-it"
    ),
]

#: The operator's own patch writes P alone at the list, at the mapping above it, or
#: as the whole document, and then adds THIRD at the list's second index; or writes P
#: and THIRD at the list and then removes its first entry.
OWN_PATCH_WRITES_THE_LIST_THEN_ADDS_THIRD = f"""\
patch:
  - op: replace
    path: /scanners/mcp-config/options/remote_url_prefixes
    value: ['{P}']
  - op: add
    path: /scanners/mcp-config/options/remote_url_prefixes/1
    value: '{THIRD}'
"""

OWN_PATCH_WRITES_THE_OPTIONS_THEN_ADDS_THIRD = f"""\
patch:
  - op: replace
    path: /scanners/mcp-config/options
    value:
      remote_url_prefixes: ['{P}']
  - op: add
    path: /scanners/mcp-config/options/remote_url_prefixes/1
    value: '{THIRD}'
"""

OWN_PATCH_WRITES_THE_DOCUMENT_THEN_ADDS_THIRD = f"""\
patch:
  - op: replace
    path: ""
    value:
      project_name: operator
      scanners:
        mcp-config:
          options:
            remote_url_prefixes: ['{P}']
  - op: add
    path: /scanners/mcp-config/options/remote_url_prefixes/1
    value: '{THIRD}'
"""

OWN_WRITES_THEN_AN_INDEX_ADD = [
    pytest.param(OWN_PATCH_WRITES_THE_LIST_THEN_ADDS_THIRD, id="the-list"),
    pytest.param(OWN_PATCH_WRITES_THE_OPTIONS_THEN_ADDS_THIRD, id="a-mapping-above-it"),
    pytest.param(OWN_PATCH_WRITES_THE_DOCUMENT_THEN_ADDS_THIRD, id="the-document"),
]

OWN_PATCH_WRITES_THE_LIST_THEN_REMOVES_ITS_FIRST = f"""\
patch:
  - op: replace
    path: /scanners/mcp-config/options/remote_url_prefixes
    value: ['{P}', '{THIRD}']
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes/0
"""

#: The operator's own patch after a.yaml's P: it adds THIRD at the list's second
#: index.
OWN_PATCH_ADDS_THIRD_SECOND = f"""\
patch:
  - op: add
    path: /scanners/mcp-config/options/remote_url_prefixes/1
    value: '{THIRD}'
"""

#: Repository files that leave no list in the document they resolve to: their own
#: patch rewrites the options mapping without one, removes the list they wrote, tests
#: the mapping, or replaces their whole document with one that writes no scanners.
REPOSITORY_PATCH_REWRITES_THE_OPTIONS = """\
project_name: repository
scanners:
  mcp-config:
    options: {}
patch:
  - op: add
    path: /scanners/mcp-config/options
    value:
      require_local: true
"""

REPOSITORY_PATCH_REMOVES_ITS_LIST = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}']
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes
"""

REPOSITORY_PATCH_TESTS_THE_OPTIONS = """\
project_name: repository
scanners:
  mcp-config:
    options: {}
patch:
  - op: test
    path: /scanners/mcp-config/options
    value: {}
"""

REPOSITORY_PATCH_REPLACES_ITS_DOCUMENT = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}']
patch:
  - op: replace
    path: ""
    value:
      project_name: repository
"""

REPOSITORY_FILES_THAT_LEAVE_NO_LIST = [
    pytest.param(
        REPOSITORY_PATCH_REWRITES_THE_OPTIONS, id="rewrites-the-mapping-above-it"
    ),
    pytest.param(REPOSITORY_PATCH_REMOVES_ITS_LIST, id="removes-its-list"),
    pytest.param(REPOSITORY_PATCH_TESTS_THE_OPTIONS, id="tests-the-mapping-above-it"),
    pytest.param(REPOSITORY_PATCH_REPLACES_ITS_DOCUMENT, id="replaces-its-document"),
]

#: Repository files that write the list last in three more ways: by their own
#: sections and then their own index operation, by their own patch, and by a base of
#: their own (repo/base.yaml, REPOSITORY_OTHER_AND_THIRD's text).
REPOSITORY_THIRD_ADDS_OTHER_FIRST = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{THIRD}']
patch:
  - op: add
    path: /scanners/mcp-config/options/remote_url_prefixes/0
    value: '{OTHER_URL}'
"""

REPOSITORY_PATCH_WRITES_OTHER_AND_THIRD = f"""\
project_name: repository
scanners: {{}}
patch:
  - op: add
    path: /scanners/mcp-config
    value:
      options:
        remote_url_prefixes: ['{OTHER_URL}', '{THIRD}']
"""

REPOSITORY_OVER_ITS_OWN_BASE = """\
project_name: repository
extends: base.yaml
"""

REPOSITORY_FILES_THAT_WRITE_THE_LIST_LAST = [
    pytest.param(
        {"repo/.ash.yaml": REPOSITORY_THIRD_ADDS_OTHER_FIRST},
        id="its-own-index-operation",
    ),
    pytest.param(
        {"repo/.ash.yaml": REPOSITORY_PATCH_WRITES_OTHER_AND_THIRD}, id="its-own-patch"
    ),
    pytest.param(
        {
            "repo/.ash.yaml": REPOSITORY_OVER_ITS_OWN_BASE,
            "repo/base.yaml": REPOSITORY_OTHER_AND_THIRD,
        },
        id="its-own-base",
    ),
]


@pytest.mark.parametrize(("owned", "extends"), UNDER_AN_OWNED_BASE)
def test_an_index_operation_cannot_empty_an_owned_list_a_repository_file_under_an_owned_base_replaced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    owned: Dict[str, str],
    extends: List[str],
) -> None:
    """The repository's list reaches the operator's file through a base of its own,
    and the chain load removes that list's first entry; the operator's own list, P
    alone, is the floor the rest of it is held to."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"a.yaml": SIBLING_P, **owned, "repo/.ash.yaml": REPOSITORY_OTHER_AND_THIRD},
        extends,
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert len(named) == 1, _warnings(ash_log)


@pytest.mark.parametrize("own_text", OWN_WRITES_THEN_AN_INDEX_ADD)
def test_an_index_operation_after_the_operator_s_own_write_of_the_list_applies_to_that_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    own_text: str,
) -> None:
    """The operator's own patch writes the list before it indexes it, so the chain
    load adds THIRD to the operator's own list, which the floor keeps whole."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"repo/.ash.yaml": REPOSITORY_OTHER_HOST},
        ["repo/.ash.yaml"],
        own_text,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P, THIRD]
    assert not [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]


def test_the_floors_view_holds_what_an_index_remove_after_the_operator_s_own_write_left(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The chain load removes P from the list the operator's own patch wrote, so the
    floors' view, which a config held to the floors is narrowed to, holds THIRD
    alone. The resolved list cannot show it: the chain's own list is THIRD alone."""
    import yaml

    from automated_security_helper.config.resolve_config import (
        _operator_chain_sections,
    )

    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"a.yaml": SIBLING_P, "repo/.ash.yaml": REPOSITORY_OTHER_HOST},
        ["a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_WRITES_THE_LIST_THEN_REMOVES_ITS_FIRST,
    )
    config = resolve_config(config_path=operator, source_dir=repository)
    # The premise: the chain load holds THIRD alone.
    assert _mcp(config).remote_url_prefixes == [THIRD]
    # The chain in the order the load reads it, each file after its bases.
    chain = [tmp_path / "a.yaml", repository / ".ash.yaml", operator]
    reads = {
        path.resolve(): yaml.safe_load(path.read_text(encoding="utf-8"))
        for path in chain
    }

    sections = _operator_chain_sections(
        "scanners", [], chain, [chain[1]], reads, [], patches=True
    )

    assert sections["mcp-config"]["options"]["remote_url_prefixes"] == [THIRD]


@pytest.mark.parametrize("repository_text", REPOSITORY_FILES_THAT_LEAVE_NO_LIST)
def test_an_index_operation_applies_where_a_repository_file_s_own_patch_leaves_no_list(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    repository_text: str,
) -> None:
    """The repository's file leaves no list in the document it resolves to, so the
    chain load adds THIRD to a.yaml's list, the operator's own, which the floor keeps
    whole."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"a.yaml": SIBLING_P, "repo/.ash.yaml": repository_text},
        ["a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_ADDS_THIRD_SECOND,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P, THIRD]
    assert not [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]


def test_control_an_index_operation_applies_where_an_owned_file_under_an_owned_base_wrote_the_list_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """Under the operator's own base the repository's list comes first and a.yaml's
    replaces it, so the operation indexes the operator's own list."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {
            "a.yaml": SIBLING_P_AND_OTHER_HOST,
            "b.yaml": OWNED_OVER_THE_REPOSITORY_THEN_A,
            "repo/.ash.yaml": REPOSITORY_OTHER_HOST,
        },
        ["b.yaml"],
        OWN_PATCH_REPLACES_THE_FIRST_PREFIX,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [THIRD, OTHER_URL]
    assert not [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]


def test_control_an_index_operation_applies_where_an_owned_base_s_own_patch_removed_its_repository_base_s_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """b.yaml's own patch removes the list its repository base wrote, so a.yaml's
    list, the operator's own, is the one the operation indexes."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {
            "a.yaml": SIBLING_P_AND_OTHER_HOST,
            "b.yaml": OWNED_OVER_THE_REPOSITORY_REMOVES_ITS_LIST,
            "repo/.ash.yaml": REPOSITORY_THIRD_HOST,
        },
        ["a.yaml", "b.yaml"],
        OWN_PATCH_REPLACES_THE_FIRST_PREFIX,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [THIRD, OTHER_URL]
    assert not [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]


@pytest.mark.parametrize("repository_files", REPOSITORY_FILES_THAT_WRITE_THE_LIST_LAST)
def test_control_an_index_operation_is_left_out_where_a_repository_file_wrote_the_list_last(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    repository_files: Dict[str, str],
) -> None:
    """The repository's list replaces a.yaml's in the chain load, so the operation
    indexes it; the operator's own list, P alone, is the floor."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"a.yaml": SIBLING_P, **repository_files},
        ["a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert len(named) == 1, _warnings(ash_log)


#: A command directory outside R, and the operator's own base and patch for the
#: command list, as SIBLING_P and OWN_PATCH_REMOVES_THE_FIRST_PREFIX are for the URL
#: list.
OTHER_COMMAND = LISTS["allowed_command_prefixes"][1]
THIRD_COMMAND = "/srv/third/bin"

SIBLING_R = f"""\
scanners:
  mcp-config:
    options:
      allowed_command_prefixes: ['{R}']
"""

OWN_PATCH_REMOVES_THE_FIRST_COMMAND = """\
patch:
  - op: remove
    path: /scanners/mcp-config/options/allowed_command_prefixes/0
"""

#: Repository files that write a prefix list under its key respelled with both
#: separators, which the chain load joins onto the list's own key where an earlier
#: base wrote it: by their own patch, or by their own sections.
REPOSITORY_PATCH_WRITES_THE_URLS_RESPELLED = f"""\
project_name: repository
scanners: {{}}
patch:
  - op: add
    path: /scanners/mcp-config
    value:
      options:
        remote-url_prefixes: ['{OTHER_URL}', '{THIRD}']
"""

REPOSITORY_WRITES_THE_URLS_RESPELLED = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote-url_prefixes: ['{OTHER_URL}', '{THIRD}']
"""

REPOSITORY_PATCH_WRITES_THE_COMMANDS_RESPELLED = f"""\
project_name: repository
scanners: {{}}
patch:
  - op: add
    path: /scanners/mcp-config
    value:
      options:
        allowed-command_prefixes: ['{OTHER_COMMAND}', '{THIRD_COMMAND}']
"""

REPOSITORY_WRITES_THE_COMMANDS_RESPELLED = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      allowed-command_prefixes: ['{OTHER_COMMAND}', '{THIRD_COMMAND}']
"""

#: The URL list with its key in dashes, a respelling a pointer's step already
#: matches.
REPOSITORY_WRITES_THE_URLS_IN_DASHES = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote-url-prefixes: ['{OTHER_URL}', '{THIRD}']
"""

#: The list's name, the operator's own base and patch for it, and the repository's
#: file.
RESPELLED_LIST_KEYS = [
    pytest.param(
        "remote_url_prefixes",
        SIBLING_P,
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
        REPOSITORY_PATCH_WRITES_THE_URLS_RESPELLED,
        id="urls-by-its-own-patch",
    ),
    pytest.param(
        "allowed_command_prefixes",
        SIBLING_R,
        OWN_PATCH_REMOVES_THE_FIRST_COMMAND,
        REPOSITORY_PATCH_WRITES_THE_COMMANDS_RESPELLED,
        id="commands-by-its-own-patch",
    ),
    pytest.param(
        "remote_url_prefixes",
        SIBLING_P,
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
        REPOSITORY_WRITES_THE_URLS_RESPELLED,
        id="urls-by-its-own-sections",
    ),
    pytest.param(
        "allowed_command_prefixes",
        SIBLING_R,
        OWN_PATCH_REMOVES_THE_FIRST_COMMAND,
        REPOSITORY_WRITES_THE_COMMANDS_RESPELLED,
        id="commands-by-its-own-sections",
    ),
    pytest.param(
        "remote_url_prefixes",
        SIBLING_P,
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
        REPOSITORY_WRITES_THE_URLS_IN_DASHES,
        id="urls-in-dashes-by-its-own-sections",
    ),
]

#: A base of the operator's own after the repository's file that writes P and
#: OTHER_URL under the URL list's key respelled with both separators.
SIBLING_P_AND_OTHER_HOST_RESPELLED = f"""\
scanners:
  mcp-config:
    options:
      remote-url_prefixes: ['{P}', '{OTHER_URL}']
"""

#: A base of the operator's own that writes P under the URL list's key respelled
#: with both separators, and the operator's own patch that removes the list's first
#: entry and then that key.
SIBLING_P_RESPELLED = f"""\
scanners:
  mcp-config:
    options:
      remote-url_prefixes: ['{P}']
"""

OWN_PATCH_REMOVES_THE_FIRST_PREFIX_THEN_THE_RESPELLED_KEY = """\
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes/0
  - op: remove
    path: /scanners/mcp-config/options/remote-url_prefixes
"""

#: Repository lists the chain load still holds when the operator's own index
#: operation runs: past a later base that leaves no list there, past the repository
#: file's own index remove or its own add at the whole segment, and for a second
#: index operation of the operator's own patch.
REPOSITORY_PATCH_REMOVES_ITS_FIRST_PREFIX = f"""\
project_name: repository
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}', '{THIRD}']
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes/0
"""

REPOSITORY_PATCH_ADDS_THE_SEGMENT = f"""\
project_name: repository
scanners: {{}}
patch:
  - op: add
    path: /scanners
    value:
      mcp-config:
        options:
          remote_url_prefixes: ['{OTHER_URL}', '{THIRD}']
"""

OWN_PATCH_REMOVES_THE_FIRST_PREFIX_TWICE = """\
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes/0
  - op: remove
    path: /scanners/mcp-config/options/remote_url_prefixes/0
"""

#: The repository's base file, which writes the URL list's key spelled with both
#: separators, and the repository's own file over it, which writes the list under its
#: own key and whose own patch removes the key spelled with both separators. The chain
#: load resolves that pointer's last step as written before it respells it, so the
#: patch takes the base's key and leaves the list.
REPOSITORY_BASE_WITH_THE_KEY_RESPELLED = f"""\
scanners:
  mcp-config:
    options:
      remote-url_prefixes: ['{OTHER_URL}']
"""

REPOSITORY_REMOVES_THE_BASE_S_RESPELLED_KEY = f"""\
project_name: repository
extends: base.yaml
scanners:
  mcp-config:
    options:
      remote_url_prefixes: ['{OTHER_URL}', '{THIRD}']
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote-url_prefixes
"""

REPOSITORY_LISTS_THAT_STAND = [
    pytest.param(
        {"repo/.ash.yaml": REPOSITORY_OTHER_AND_THIRD, "c.yaml": SIBLING_GRYPE_OFF},
        ["a.yaml", "repo/.ash.yaml", "c.yaml"],
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
        id="a-later-base-leaves-no-list",
    ),
    pytest.param(
        {"repo/.ash.yaml": REPOSITORY_PATCH_REMOVES_ITS_FIRST_PREFIX},
        ["a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
        id="its-own-index-remove",
    ),
    pytest.param(
        {"repo/.ash.yaml": REPOSITORY_PATCH_ADDS_THE_SEGMENT},
        ["a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
        id="its-own-add-at-the-segment",
    ),
    pytest.param(
        {"repo/.ash.yaml": REPOSITORY_OTHER_AND_THIRD},
        ["a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX_TWICE,
        id="a-second-index-operation",
    ),
    pytest.param(
        {
            "repo/.ash.yaml": REPOSITORY_REMOVES_THE_BASE_S_RESPELLED_KEY,
            "repo/base.yaml": REPOSITORY_BASE_WITH_THE_KEY_RESPELLED,
        },
        ["a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX,
        id="its-own-remove-of-a-respelled-sibling-key",
    ),
]


@pytest.mark.parametrize(
    ("name", "own_base", "own_patch", "repository_text"), RESPELLED_LIST_KEYS
)
def test_an_index_operation_is_left_out_where_a_repository_file_respelled_the_list_s_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    name: str,
    own_base: str,
    own_patch: str,
    repository_text: str,
) -> None:
    """The chain load joins the repository's key onto the operator's spelling of the
    list, so its list replaces a.yaml's and the operation indexes it; the operator's
    own list is the floor."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"a.yaml": own_base, "repo/.ash.yaml": repository_text},
        ["a.yaml", "repo/.ash.yaml"],
        own_patch,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert getattr(_mcp(config), name) == LISTS[name][0]
    named = [w for w in _warnings(ash_log) if name in w]
    assert len(named) == 1, _warnings(ash_log)


def test_control_an_owned_key_with_both_separators_is_not_read_as_that_file_s_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """b.yaml, the operator's own, writes the list after the repository's file under
    a key spelled with both separators, which the chain load joins onto the list, so
    the operation indexes b.yaml's list. The floors' view counts a key so spelled as
    a write only for a repository file, so it leaves the operation out and holds the
    list as b.yaml wrote it: the floor drops THIRD, which the operator's own replace
    put in, and names the setting once."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {
            "a.yaml": SIBLING_P,
            "repo/.ash.yaml": REPOSITORY_OTHER_HOST,
            "b.yaml": SIBLING_P_AND_OTHER_HOST_RESPELLED,
        },
        ["a.yaml", "repo/.ash.yaml", "b.yaml"],
        OWN_PATCH_REPLACES_THE_FIRST_PREFIX,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [OTHER_URL]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert len(named) == 1, _warnings(ash_log)


def test_control_an_owned_key_kept_beside_the_list_is_not_read_as_a_write_of_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """a.yaml and c.yaml, the operator's own, write P under the list's key spelled
    with both separators, a.yaml before b.yaml's list and c.yaml after the
    repository's. The chain load lands c.yaml's key on a.yaml's, beside the list, so
    the list the first operation indexes is the repository's. The floors' view does
    not read c.yaml's key as a write of the list, so it leaves that operation out,
    and the operator's own list, P alone, is the floor."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {
            "a.yaml": SIBLING_P_RESPELLED,
            "b.yaml": SIBLING_P,
            "repo/.ash.yaml": REPOSITORY_OTHER_AND_THIRD,
            "c.yaml": SIBLING_P_RESPELLED,
        },
        ["a.yaml", "b.yaml", "repo/.ash.yaml", "c.yaml"],
        OWN_PATCH_REMOVES_THE_FIRST_PREFIX_THEN_THE_RESPELLED_KEY,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert len(named) == 1, _warnings(ash_log)


@pytest.mark.parametrize(("files", "extends", "own_patch"), REPOSITORY_LISTS_THAT_STAND)
def test_control_an_index_operation_is_left_out_where_a_repository_list_stands_before_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ash_log: List[logging.LogRecord],
    files: Dict[str, str],
    extends: List[str],
    own_patch: str,
) -> None:
    """The chain load still holds the repository's list where the operator's own
    index operation runs, so the operation indexes it; the operator's own list, P
    alone, is the floor."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path, {"a.yaml": SIBLING_P, **files}, extends, own_patch
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert len(named) == 1, _warnings(ash_log)


#: The operator's own plain remove of the key a repository base wrote spelled with
#: both separators: the patch of the operator's file removes the key the options
#: model would refuse, and the repository's own file writes the list under its own
#: key. The chain load resolves the pointer's last step as written, so the patch
#: takes the base's key and leaves the repository's list.
OWN_PATCH_REMOVES_THE_RESPELLED_KEY = """\
patch:
  - op: remove
    path: /scanners/mcp-config/options/remote-url_prefixes
"""


def test_an_operator_s_own_remove_of_a_key_only_a_repository_file_wrote_keeps_its_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """The operator's own remove takes the key the repository's first base wrote, as
    the chain load resolves the pointer, and leaves the repository's list.

    The pointer's last step could also land on the operator's own list, as a
    respelling of it. The view leaves the remove out where a repository file wrote
    the step spelled as the pointer spells it, so the operator's own list, P alone,
    stays in the view and is the floor, and the warning names the setting."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {
            "repo/first.yaml": REPOSITORY_BASE_WITH_THE_KEY_RESPELLED,
            "a.yaml": SIBLING_P,
            "repo/.ash.yaml": REPOSITORY_OTHER_AND_THIRD,
        },
        ["repo/first.yaml", "a.yaml", "repo/.ash.yaml"],
        OWN_PATCH_REMOVES_THE_RESPELLED_KEY,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [P]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert len(named) == 1, _warnings(ash_log)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "the view holds an owned key spelled with both separators beside the list a "
        "repository file wrote, where the chain load joins it onto that list, so it "
        "leaves the operator's replace out and the floor is the list as it stood "
        "before the replace"
    ),
)
def test_a_replace_on_an_owned_key_joined_onto_a_repository_list_is_applied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ash_log: List[logging.LogRecord]
) -> None:
    """The repository's file writes the URL list, and the operator's own base writes
    P under the key spelled with both separators, which the chain load joins onto
    that list. The operator's own patch then replaces the list's only entry with
    THIRD, so the list the load holds is THIRD alone.

    A strict expected failure: the view holds the key beside the list, so the replace
    finds no list to index and the floor is P. The config's list, THIRD, has no entry
    under it, so it takes P, the entry the replace took out, and the warning names
    the setting. Once the view joins the key as the load does, the floor is THIRD,
    this test passes, the strict mark fails that run, and the mark goes."""
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_ALLOWED_CONFIG_ROOTS", raising=False)
    repository, operator = _own_file_over(
        tmp_path,
        {"repo/.ash.yaml": REPOSITORY_OTHER_HOST, "b.yaml": SIBLING_P_RESPELLED},
        ["repo/.ash.yaml", "b.yaml"],
        OWN_PATCH_REPLACES_THE_FIRST_PREFIX,
    )

    config = resolve_config(config_path=operator, source_dir=repository)

    assert _mcp(config).remote_url_prefixes == [THIRD]
    named = [w for w in _warnings(ash_log) if "remote_url_prefixes" in w]
    assert not named, _warnings(ash_log)
