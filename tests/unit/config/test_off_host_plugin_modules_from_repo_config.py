# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A config in the scanned tree cannot load ASH's plugin packages that send data off the host.

ASH's own plugin packages are installed code, so ``plugin_module_trust`` keeps an
in-tree config's entries that name them. The exception is a package whose plugins
send data to a remote service, in some cases with the operator's credentials, or hold
sends that ASH turns off: ``ash_aws_plugins``, whose reporters send findings to AWS;
``ash_snyk_plugins``, whose scanner sends the scanned source to Snyk with the
operator's Snyk token; ``ash_ggshield_plugins``, which sends the scanned files to
GitGuardian; ``ash_dependency_check_plugins``, which downloads vulnerability data,
looks packages up and sends an npm audit payload; ``ash_kingfisher_plugins``, which
sends candidate credentials to their providers only when the operator turns
validation on and the scan is online; and ``ash_kics_plugins``, whose scanner makes
three requests of its own that ASH turns off. The snyk-code and dependency-check
scanners are enabled as soon as their module is loaded, so naming either package was
enough to send the data off the host:
dependency-check's sends run whenever its module is loaded. The AWS reporters and the
ggshield scanner ship off, and Kingfisher validates a credential only when the
operator turns validation on, so for those three the refusal is a second layer behind
that default. The KICS scanner is enabled as soon as its module is loaded and ASH
turns its three sends off; the refusal stays because the switches follow the tool's
source and the binary's traffic was not captured. Only the operator can add them now.
See config/plugin_module_trust.py.

The table is declared there, because the layer rules forbid ``config`` importing a
plugin module, and this file holds it to what the plugins declare, in both
directions (``test_every_plugin_package_that_sends_data_off_the_host_is_listed``): a
package outside ``ash_builtin`` is listed when a reporter of it sets
``sends_off_host = True`` or when a scanner of it declares, in the network row of its
operational facets, a send of data ASH reads from the scan: the scanned source, a
package lookup, a candidate credential sent to its issuer, or a report to the tool's
vendor. The control plants a test-only plugin that declares each such send in a
package the table lacks, and the derivation has to flag it.

The derivation does not read a fetch of a resource that ASH, the tool or the operator
chose (a vulnerability database, a ruleset registry, a bundle of checks): the request
carries nothing from the scan. Two fetches ask for resources the scanned repository
names, and the derivation does not read them either: trivy-repo fetches the source of
each Terraform module the repository's files name (a registry module, an archive, or a
``git::`` address, against which the host's git runs), and guarddog's ``verify``
downloads every dependency the scanned manifest names. The table does not list
``ash_trivy_plugins`` or ``ash_guarddog_plugins``.
"""

import ast
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from unittest.mock import patch

import pytest
import yaml

from automated_security_helper.base import scanner_operational_facets as opsf
from automated_security_helper.config.plugin_module_trust import (
    OFF_HOST_PLUGIN_PACKAGES,
    OFF_HOST_PLUGIN_SENDS,
    off_host_package,
)
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.enums import OfflineStrategy
from automated_security_helper.utils.log import ASH_LOGGER
from tests.utils.helpers import checkout_env, importing_this_checkout

AWS = "automated_security_helper.plugin_modules.ash_aws_plugins"
DEPENDENCY_CHECK = (
    "automated_security_helper.plugin_modules.ash_dependency_check_plugins"
)
GGSHIELD = "automated_security_helper.plugin_modules.ash_ggshield_plugins"
KICS = "automated_security_helper.plugin_modules.ash_kics_plugins"
KINGFISHER = "automated_security_helper.plugin_modules.ash_kingfisher_plugins"
SNYK = "automated_security_helper.plugin_modules.ash_snyk_plugins"
OFF_HOST = [AWS, DEPENDENCY_CHECK, GGSHIELD, KICS, KINGFISHER, SNYK]
#: A word each package's text must hold, so that a text that stopped saying what the
#: package sends fails. The text itself is plugin_module_trust.OFF_HOST_PLUGIN_SENDS.
SEND_NAMED = {
    AWS: "findings",
    DEPENDENCY_CHECK: "vulnerability data",
    GGSHIELD: "GitGuardian",
    KICS: "error-report",
    KINGFISHER: "credentials",
    SNYK: "source",
}
#: The sends dependency-check keeps on, each as a phrase its text must hold: the
#: vulnerability data downloads, the Maven Central lookups, and the npm audit request
#: (the scanner module's "Sends" section). The yarn audit and pnpm audit runs are off,
#: with the other four analyzers that start a program, so the text names neither. What
#: the RetireJS analyzer fetches was not read, so the text does not name it.
DEPENDENCY_CHECK_SENDS = (
    "vulnerability data",
    "Maven Central",
    "npm audit",
)
#: Words of the two audit runs that ASH turns off, which the text must not hold.
DEPENDENCY_CHECK_TURNED_OFF_RUNS = ("yarn", "pnpm")
#: The two alpha packages whose scanners declare a fetch from resources the scanned
#: repository names: trivy-repo's module sources and guarddog's ``verify`` downloads.
TRIVY = "automated_security_helper.plugin_modules.ash_trivy_plugins"
GUARDDOG = "automated_security_helper.plugin_modules.ash_guarddog_plugins"
#: The alpha packages an in-tree config can still add.
ALPHA = [
    TRIVY,
    "automated_security_helper.plugin_modules.ash_ferret_plugins",
    GUARDDOG,
    "automated_security_helper.plugin_modules.ash_hadolint_plugins",
]
BUILTIN = "automated_security_helper.plugin_modules.ash_builtin"
REPO = Path(__file__).resolve().parents[3]
#: The conformance tests' fixture plugin (a declarative stand-in, never registered):
#: the control plants its scanner's register row with a different network row.
FIXTURE_PLUGIN = REPO / "tests" / "unit" / "plugin_conformance" / "fixture_plugin"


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


def _module_warnings(records: List[logging.LogRecord]) -> List[str]:
    return [w for w in _warnings(records) if "ash_plugin_modules" in w]


def _tree(tmp_path: Path, modules: List[str]) -> Path:
    source = tmp_path / "repo"
    source.mkdir(parents=True)
    (source / ".ash.yaml").write_text(
        yaml.safe_dump({"project_name": "scanned", "ash_plugin_modules": modules})
    )
    return source


#: Each package of the table and a module inside it: the entries an in-tree config
#: may not add.
ENTRIES_AN_IN_TREE_CONFIG_CANNOT_ADD = [
    AWS,
    f"{AWS}.s3_reporter",
    f"{AWS}.bedrock_summary_reporter",
    DEPENDENCY_CHECK,
    f"{DEPENDENCY_CHECK}.dependency_check_scanner",
    GGSHIELD,
    f"{GGSHIELD}.ggshield_scanner",
    KICS,
    f"{KICS}.kics_scanner",
    KINGFISHER,
    f"{KINGFISHER}.kingfisher_scanner",
    SNYK,
    f"{SNYK}.snyk_code_scanner",
]


@pytest.mark.parametrize("entry", ENTRIES_AN_IN_TREE_CONFIG_CANNOT_ADD)
@pytest.mark.unit
def test_an_in_tree_config_cannot_add_them(tmp_path, ash_log, entry):
    source = _tree(tmp_path, [entry])

    config = resolve_config(source_dir=source)

    assert entry not in config.ash_plugin_modules
    warnings = _module_warnings(ash_log)
    assert len(warnings) == 1, _warnings(ash_log)
    # The entry, then what its package sends, in parentheses: the table's text for the
    # package the entry is or is inside, and that text names the send. The texts hold
    # no parenthesis (test_each_text_names_its_send), so the first ")" closes it.
    package = off_host_package(entry)
    assert package is not None
    reason = warnings[0].split(f"{entry!r} (", 1)[1].split(")", 1)[0]
    assert reason == OFF_HOST_PLUGIN_SENDS[package], warnings[0]
    assert SEND_NAMED[package] in reason, warnings[0]
    assert "--ash-plugin-modules" in warnings[0]


@pytest.mark.unit
def test_each_text_names_its_send():
    """The table holds exactly these packages, and each text names its send.

    A text holds no parenthesis and no comma, because the warning shows it as
    ``'<module>' (<text>)``, the denial of a delivered config as
    ``entry number N (<text>)``, and each joins the entries of one message with
    commas.
    """
    assert sorted(OFF_HOST_PLUGIN_SENDS) == sorted(OFF_HOST) == sorted(SEND_NAMED)
    for package, text in OFF_HOST_PLUGIN_SENDS.items():
        assert SEND_NAMED[package] in text, (package, text)
        assert not {"(", ")", ","} & set(text), (package, text)


@pytest.mark.unit
def test_the_dependency_check_text_names_each_send_that_stays_on():
    """The text names each send the scanner keeps on, so the warning a refused entry
    gets says what loading the module lets the tool do. It names the telemetry call
    ASH turns off too, because the scanner's row declares it (``VENDOR_REPORT``) and
    ``test_each_text_names_the_sends_its_plugins_declare`` holds the text to the row.
    OSS Index, which ASH turns off and no row declares, the text need not name. The
    yarn audit and pnpm audit runs are off too (``--disableYarnAudit`` and
    ``--disablePnpmAudit``), so the text names neither: a warning that listed them
    would say the module lets the tool start a package manager, which it no longer
    does. It does not name RetireJS either: what that analyzer fetches was not read,
    so the text cannot claim a lookup there."""
    text = OFF_HOST_PLUGIN_SENDS[DEPENDENCY_CHECK]
    for send in DEPENDENCY_CHECK_SENDS:
        assert send in text, (send, text)
    assert "telemetry call that ASH turns off" in text, text
    for word in DEPENDENCY_CHECK_TURNED_OFF_RUNS:
        assert word not in text, (word, text)
    assert "RetireJS" not in text, text


@pytest.mark.unit
def test_the_other_entries_of_that_config_are_kept(tmp_path, ash_log):
    source = _tree(tmp_path, [*OFF_HOST, *ALPHA])

    config = resolve_config(source_dir=source)

    assert config.ash_plugin_modules == ALPHA
    warnings = _module_warnings(ash_log)
    assert len(warnings) == 1, _warnings(ash_log)
    assert all(repr(package) in warnings[0] for package in OFF_HOST), warnings[0]


# --------------------------------------------------------------------------- #
# The drop is recorded on the config, so the scan can say it lost the entry
# --------------------------------------------------------------------------- #
#
# ``confine_plugin_modules`` drops the entry and logs one warning. The entries it
# dropped were a local list that nothing kept, so the scan's results, summary, exit
# status and MCP status read the scan as complete: a repository whose config asked for
# KICS or dependency-check lost that coverage with a log line to say so. The config now
# records each dropped entry as (the module as the file wrote it, the reason the
# warning gives), beside ``_resolution_warnings``, and the scan carries the record on
# (tests/unit/core/phases/test_scan_phase_expected_scanner_roster.py).


@pytest.mark.parametrize("entry", ENTRIES_AN_IN_TREE_CONFIG_CANNOT_ADD)
@pytest.mark.unit
def test_the_config_records_each_entry_it_drops_with_the_reason(
    tmp_path, ash_log, entry
):
    """Red at the base: the config has no such record."""
    source = _tree(tmp_path, [entry])

    config = resolve_config(source_dir=source)

    package = off_host_package(entry)
    assert package is not None
    assert config._dropped_plugin_modules == [(entry, OFF_HOST_PLUGIN_SENDS[package])]
    # The warning is as it was, and names the same entry and reason.
    warnings = _module_warnings(ash_log)
    assert len(warnings) == 1, _warnings(ash_log)
    assert f"{entry!r} ({OFF_HOST_PLUGIN_SENDS[package]})" in warnings[0]


@pytest.mark.unit
def test_every_dropped_entry_is_recorded_once_in_the_order_the_file_wrote_it(
    tmp_path, ash_log
):
    """The entries the config keeps are not recorded; each one it drops is."""
    source = _tree(tmp_path, [*OFF_HOST, *ALPHA])

    config = resolve_config(source_dir=source)

    assert config.ash_plugin_modules == ALPHA
    assert config._dropped_plugin_modules == [
        (package, OFF_HOST_PLUGIN_SENDS[package]) for package in OFF_HOST
    ]


@pytest.mark.unit
def test_an_entry_the_file_read_from_the_environment_is_recorded_as_the_warning_shows_it(
    tmp_path, monkeypatch, ash_log
):
    """The name is what the warning shows, never the environment's value: the record
    reaches the results file and the MCP payload, which never carry such a value."""
    monkeypatch.setenv("ASH_OFF_HOST_DROP_PROBE", AWS)
    source = tmp_path / "repo"
    source.mkdir()
    (source / ".ash.yaml").write_text(
        "project_name: scanned\nash_plugin_modules:\n  - ${ASH_OFF_HOST_DROP_PROBE}\n",
        encoding="utf-8",
    )

    config = resolve_config(source_dir=source)

    assert AWS not in config.ash_plugin_modules
    assert config._dropped_plugin_modules == [("<value>", OFF_HOST_PLUGIN_SENDS[AWS])]
    warnings = _module_warnings(ash_log)
    assert len(warnings) == 1, _warnings(ash_log)
    assert f"'<value>' ({OFF_HOST_PLUGIN_SENDS[AWS]})" in warnings[0]
    assert AWS not in warnings[0]


@pytest.mark.unit
def test_a_config_that_drops_nothing_records_nothing(tmp_path, ash_log):
    """Control, green at the base and after: the entries an in-tree config may add
    are kept, and nothing is recorded for them."""
    config = resolve_config(source_dir=_tree(tmp_path, ALPHA))

    assert config.ash_plugin_modules == ALPHA
    assert getattr(config, "_dropped_plugin_modules", []) == []


@pytest.mark.parametrize("package", OFF_HOST)
@pytest.mark.unit
def test_an_operator_config_outside_the_tree_records_nothing(
    tmp_path, ash_log, package
):
    """Control: the operator's own file may name the package, so nothing is dropped
    and nothing is recorded. Green at the base and after."""
    _tree(tmp_path, [])
    operator = tmp_path / "operator.yaml"
    operator.write_text(yaml.safe_dump({"ash_plugin_modules": [package]}))

    config = resolve_config(config_path=operator, source_dir=tmp_path / "repo")

    assert config.ash_plugin_modules == [package]
    assert getattr(config, "_dropped_plugin_modules", []) == []


@pytest.mark.parametrize("package", OFF_HOST)
@pytest.mark.unit
def test_an_uploaded_config_cannot_add_them(tmp_path, ash_log, package):
    upload = tmp_path / "upload" / "ash.yaml"
    upload.parent.mkdir()
    upload.write_text(yaml.safe_dump({"ash_plugin_modules": [package]}))
    source = tmp_path / "repo"
    source.mkdir()

    from automated_security_helper.core.exceptions import ASHConfigFieldDeniedError

    with pytest.raises(ASHConfigFieldDeniedError) as refused:
        resolve_config(config_path=upload, source_dir=source, untrusted_config=True)
    assert "entry number 1" in str(refused.value)
    assert f"({OFF_HOST_PLUGIN_SENDS[package]})" in str(refused.value)


@pytest.mark.parametrize("package", OFF_HOST)
@pytest.mark.parametrize("delivered", ["upload", "tree"])
@pytest.mark.unit
def test_a_config_an_mcp_client_delivered_cannot_add_them(
    tmp_path, monkeypatch, ash_log, package, delivered
):
    """Resolved the way the MCP tools resolve a client's config.

    An upload named as ``config_path`` is resolved with ``untrusted_config`` when
    ``config_is_client_supplied`` says a client delivered it; a delivered tree's
    own ``.ash.yaml`` is found inside the scanned tree.
    """
    from automated_security_helper.cli.mcp.sandbox import config_is_client_supplied

    root = tmp_path / "ash-mcp"
    source = root / "session-a" / "source"
    source.mkdir(parents=True)
    (root / "session-a" / "config").mkdir()
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(root))
    document = yaml.safe_dump(
        {"project_name": "delivered", "ash_plugin_modules": [package, *ALPHA]}
    )
    if delivered == "upload":
        config_path = root / "session-a" / "upload-staging" / "ash.yaml"
    else:
        config_path = source / ".ash.yaml"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(document)
    assert config_is_client_supplied(config_path)

    from automated_security_helper.core.exceptions import ASHConfigFieldDeniedError

    # Refused, naming the package's entry by its place (the first), rather than
    # resolved with it left out.
    with pytest.raises(ASHConfigFieldDeniedError) as refused:
        resolve_config(
            config_path=config_path,
            source_dir=source,
            untrusted_config=config_is_client_supplied(config_path),
            fallback_to_default=True,
        )
    assert "entry number 1" in str(refused.value)
    assert f"({OFF_HOST_PLUGIN_SENDS[package]})" in str(refused.value)
    # The alpha entries that follow it (entries 2 to 5) are kept, so none is named.
    assert "entry number 2" not in str(refused.value)


@pytest.mark.parametrize("package", OFF_HOST)
@pytest.mark.unit
def test_an_operator_config_outside_the_tree_can(tmp_path, ash_log, package):
    _tree(tmp_path, [])
    operator = tmp_path / "operator.yaml"
    operator.write_text(yaml.safe_dump({"ash_plugin_modules": [package]}))

    config = resolve_config(config_path=operator, source_dir=tmp_path / "repo")

    assert config.ash_plugin_modules == [package]
    assert not _warnings(ash_log)


@pytest.mark.parametrize("package", OFF_HOST)
@pytest.mark.unit
def test_an_operator_default_config_replaced_by_the_tree_can(
    tmp_path, ash_log, package
):
    source = _tree(tmp_path, [package])
    operator = tmp_path / "operator.yaml"
    operator.write_text(yaml.safe_dump({"ash_plugin_modules": [package]}))

    config = resolve_config(
        config_path=source / ".ash.yaml",
        source_dir=source,
        trusted_config_path=operator,
    )

    assert config.ash_plugin_modules == [package]


@pytest.mark.parametrize("package", OFF_HOST)
@pytest.mark.parametrize("key", ["ash_plugin_modules", "ash-plugin-modules"])
@pytest.mark.unit
def test_config_overrides_can(tmp_path, ash_log, key, package):
    source = _tree(tmp_path, [])

    config = resolve_config(
        source_dir=source, config_overrides=[f'{key}+=["{package}"]']
    )

    assert package in config.ash_plugin_modules


@pytest.mark.parametrize("package", OFF_HOST)
@pytest.mark.parametrize("how", ["option", "environment"])
@pytest.mark.unit
def test_the_command_line_hands_them_to_the_scan(tmp_path, monkeypatch, how, package):
    """``--ash-plugin-modules`` and ``ASH_PLUGIN_MODULES`` reach the scan as given."""
    from typer.testing import CliRunner

    from automated_security_helper.cli.main import app

    source = _tree(tmp_path, [package])
    monkeypatch.chdir(source)
    args = ["scan", "--source-dir", str(source)]
    env = {"ASH_PLUGIN_MODULES": package} if how == "environment" else {}
    if how == "option":
        args += ["--ash-plugin-modules", package]

    with patch("automated_security_helper.cli.scan.run_ash_scan") as run:
        result = CliRunner(env=env).invoke(app, args)

    assert result.exit_code == 0, result.output
    assert run.call_args.kwargs["ash_plugin_modules"] == [package]


# Run in a subprocess, because loading a plugin package registers its plugins for
# the rest of the process: the scan engine built over a config resolved from an
# in-tree file that lists argv[2], with argv[3:] as --ash-plugin-modules.
_ENGINE_LOADS = """
import json, sys
from pathlib import Path
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.core.execution_engine import ScanExecutionEngine
from automated_security_helper.plugins import ash_plugin_manager

source = Path(sys.argv[1])
config = resolve_config(source_dir=source)
ScanExecutionEngine(
    context=PluginContext(source_dir=source, output_dir=source.parent / "out",
                          work_dir=source.parent / "work", config=config),
    show_progress=False,
    ash_plugin_modules=sys.argv[3:],
)
print(json.dumps({
    "config": config.ash_plugin_modules,
    "loaded": sorted({c.__module__ for kind in ("scanner", "reporter")
                      for c in ash_plugin_manager.plugin_modules(kind)
                      if c.__module__.startswith(sys.argv[2] + ".")}),
}))
"""


@pytest.mark.parametrize(
    "package, plugin",
    [
        (AWS, f"{AWS}.s3_reporter"),
        (DEPENDENCY_CHECK, f"{DEPENDENCY_CHECK}.dependency_check_scanner"),
        (GGSHIELD, f"{GGSHIELD}.ggshield_scanner"),
        (KICS, f"{KICS}.kics_scanner"),
        (KINGFISHER, f"{KINGFISHER}.kingfisher_scanner"),
        (SNYK, f"{SNYK}.snyk_code_scanner"),
    ],
)
@pytest.mark.integration
def test_the_scan_engine_loads_them_only_from_the_command_line(
    tmp_path, package, plugin
):
    source = _tree(tmp_path, [package])

    def engine(*cli_modules: str) -> Dict[str, List[str]]:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                importing_this_checkout(_ENGINE_LOADS),
                str(source),
                package,
                *cli_modules,
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
            timeout=300,
        )
        return json.loads(result.stdout.strip().splitlines()[-1])

    from_the_tree = engine()
    from_the_command_line = engine(package)

    assert from_the_tree == {"config": [], "loaded": []}
    assert from_the_command_line["config"] == []
    assert plugin in from_the_command_line["loaded"]


@pytest.mark.unit
def test_ash_alpha_plugins_file_keeps_its_modules(tmp_path, ash_log):
    """This repository's own CI scan loads these from a config inside its tree.

    snyk is not among them: the CI legs that use this file pass it with
    --ash-plugin-modules (.github/actions/run-scan-test/action.yml).
    """
    alpha = REPO / ".ash" / ".ash_alpha_plugins.yaml"
    source = tmp_path / "repo"
    (source / ".ash").mkdir(parents=True)
    copied = source / ".ash" / ".ash_alpha_plugins.yaml"
    copied.write_text(alpha.read_text())

    config = resolve_config(config_path=copied, source_dir=source)

    assert config.ash_plugin_modules == ALPHA
    assert not _module_warnings(ash_log)


@pytest.mark.unit
def test_the_ci_legs_using_that_file_pass_snyk_on_the_command_line():
    """Every scan the run-scan-test action starts with the alpha file names snyk."""
    action = (REPO / ".github" / "actions" / "run-scan-test" / "action.yml").read_text()
    scans = [
        line
        for line in action.splitlines()
        if ".ash_alpha_plugins.yaml" in line
        and line.lstrip().startswith(("ash ", "./ash ", "Invoke-ASH "))
        and " config validate " not in line
        and " dependencies install" not in line
    ]

    assert len(scans) == 5, scans
    for line in scans:
        assert f"--ash-plugin-modules {SNYK}" in line, line


_NETWORK_MODULES = {
    "_socket",
    "_ssl",
    "aiohttp",
    "azure",
    "boto3",
    "botocore",
    "ftplib",
    "github",
    "google.cloud",
    "grpc",
    "http.client",
    "httpx",
    "imaplib",
    "paramiko",
    "poplib",
    "requests",
    "slack_sdk",
    "smtplib",
    "socket",
    "telnetlib",
    "urllib.request",
    "urllib3",
    "websocket",
    "websockets",
    "xmlrpc",
}
#: Functions a network module above also holds that open no connection. An import
#: that takes only these from it is not network use; any other name from the same
#: module still is. url2pathname turns a file: URL into a local path:
#: utils/ash_install.py reads ASH's own install location from pip's
#: direct_url.json with it, and the gitlab-sast reporter and the suppression
#: expiration checker reach that module through utils/symbol_spans' install hint.
_CONNECTIONLESS_IMPORTS = {"urllib.request": {"url2pathname", "pathname2url"}}
_PROCESS_MODULES = {
    "_posixsubprocess",
    "_winapi",
    "nt",
    "posix",
    "asyncio.subprocess",
    "concurrent.futures.ProcessPoolExecutor",
    "concurrent.futures.process",
    "multiprocessing",
    "pty",
    "subprocess",
}
_OS_PROCESS_FUNCTIONS = {
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "fork",
    "forkpty",
    "popen",
    "posix_spawn",
    "posix_spawnp",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "system",
}
_PROCESS_CALLS = {
    f"{module}.{name}"
    for module in ("os", "posix", "nt")
    for name in _OS_PROCESS_FUNCTIONS
}
_PROCESS_MODULES |= {
    f"{module}.{name}"
    for module in ("os", "posix", "nt")
    for name in _OS_PROCESS_FUNCTIONS
}
_DYNAMIC_IMPORT_CALLS = {"importlib.import_module", "__import__"}
# Either can call connect() or system() without going through the modules above.
_NATIVE_MODULES = {"cffi", "ctypes"}
# Followed from a reporter or event handler module: ASH's plugin modules and its
# shared helpers, where a reporter's network or process use could live.
_FOLLOWED = (
    "automated_security_helper.plugin_modules.",
    "automated_security_helper.utils.",
)

#: Modules a reporter or event handler reaches that start processes, with what
#: they run. Each runs a local program. A new one fails the test below until it is
#: added here, or its package is added to OFF_HOST_PLUGIN_PACKAGES.
_REVIEWED_LOCAL_PROCESSES = {
    # Reached from the markdown, text and flat-json reporters through
    # utils.content_db_staleness, which runs grype's and trivy's database status
    # commands to read when their databases were built.
    "automated_security_helper.utils.subprocess_utils": "spawn_run, a local tool",
    "automated_security_helper.utils.sandbox.backends": (
        "probes for the local sandbox programs, reached through subprocess_utils"
    ),
    # Reached from the same reporters because utils.content_db_staleness imports
    # EMPTY_TOOL_CONFIG from it (the empty config file its status commands pass).
    # The reporters call none of its functions. Its own spawns, through
    # spawn_run, are grype db update and trivy's database downloads, run by the
    # scanners before an online scan; they send no scan data.
    "automated_security_helper.utils.content_db_refresh": (
        "spawn_run for grype and trivy database updates, a local tool; "
        "reporters import only EMPTY_TOOL_CONFIG"
    ),
    # Reached from the reporters through the shared scan-set and tool helpers.
    # Each runs a local program and sends nothing: get_scan_set asks the local
    # git for the repository root and its file list, pre_installed_tool probes
    # whether a scanner tool is installed, scan_output_dirs asks git which
    # output directories are ignored, and uv_tool_runner starts the local uv
    # tool processes, all through subprocess/spawn_run.
    "automated_security_helper.utils.get_scan_set": (
        "subprocess.run of the local git, for the scanned tree's file set"
    ),
    "automated_security_helper.utils.pre_installed_tool": (
        "spawn_run probes for locally installed scanner tools"
    ),
    "automated_security_helper.utils.scan_output_dirs": (
        "spawn_run of the local git, to leave output directories out of a scan"
    ),
    "automated_security_helper.utils.uv_tool_runner": (
        "subprocess orchestration of the local uv-run tools"
    ),
}

#: Modules a reporter or event handler reaches that import a module chosen at run
#: time, with what they import.
_REVIEWED_DYNAMIC_IMPORTS = {
    "automated_security_helper.utils.symbol_spans": (
        "tree_sitter and its installed grammar packages, to parse source locally"
    ),
    "automated_security_helper.utils.subprocess_utils": (
        "ctypes for the Win32 console process list, a local read; no module "
        "is chosen at run time"
    ),
}


#: Scanners that ask the sandbox for a network (``sandbox_requirements.network`` or
#: ``network_requires_grant``) and declare no send of data ASH reads from the scan, in
#: the packages an in-tree config can add, with what the network is for. A scanner
#: reaches the network through the program it runs, which the import walk below cannot
#: see, so its sandbox declaration is read as well as its operational facets, and the
#: two have to agree. A new one fails the test below until it is added here, or until
#: its plugin declares what it sends, which lists its package. A scanner that is also
#: handed a credential (``sandbox_requirements.env_names``) sends with the operator's
#: identity, so it cannot be listed here.
_REVIEWED_NETWORK_SCANNERS = {
    "trivy-repo": (
        "trivy, scanning against the databases ASH downloads before an online scan "
        "(utils/content_db_refresh.py), and fetching the source of each Terraform "
        "module the repository's files name when an online scan runs its "
        "misconfiguration scanner; it is handed no credential"
    ),
}

#: Every ``Fetched`` member, placed in one of the two mappings below with what its
#: request carries. ``test_every_fetched_member_is_classified_as_a_send_or_not`` fails
#: for a member that is in neither or in both, so a member added to the vocabulary is
#: placed here when it is added. ``_SENDING_FETCHES``, what the derivation reads, is
#: the keys of the first mapping.
#:
#: A send moves data ASH reads from the scan off the host, and a plugin that declares
#: one makes its package listed. A reporter says so with ``sends_off_host = True``. A
#: scanner says so in the network row of its operational facets
#: (base/scanner_operational_facets.py): ``SOURCE_UPLOAD`` under a service upload,
#: ``PACKAGE_METADATA``, ``ISSUER_VERIFICATION`` or ``VENDOR_REPORT``. A row that
#: names one declares the send whether or not ASH turns it off, so KICS, whose three
#: sends ASH switches off, and Kingfisher, whose validation only the operator can turn
#: on, are derived like the scanners that always send.
_FETCHED_SENDS: Dict[opsf.Fetched, str] = {
    opsf.Fetched.SOURCE_UPLOAD: "the scanned source, uploaded to a service",
    opsf.Fetched.PACKAGE_METADATA: (
        "the packages the scanned manifests name, sent to a registry or a service "
        "to be looked up"
    ),
    opsf.Fetched.ISSUER_VERIFICATION: (
        "a candidate credential found in the scan, sent to the provider that issued it"
    ),
    opsf.Fetched.VENDOR_REPORT: (
        "something derived from the scan, sent to the tool's own vendor"
    ),
}
#: A fetch brings a resource to the host, and the derivation does not read it. Its
#: request asks for a resource that ASH, the tool or the operator chose, so it carries
#: nothing from the scan, except for the two in ``_FETCHES_THE_REPOSITORY_NAMES``.
_FETCHED_NOT_SENDS: Dict[opsf.Fetched, str] = {
    opsf.Fetched.RULESET_REGISTRY: "rules, from a ruleset registry",
    opsf.Fetched.VULN_DB: "a vulnerability database, downloaded by the tool or by ASH",
    opsf.Fetched.CHECKS_BUNDLE: "a bundle of checks, downloaded by the tool",
    opsf.Fetched.ADVISORY_FEED: (
        "advisories; a scanner that sends package names to get them declares "
        "PACKAGE_METADATA as well, as npm-audit's row does"
    ),
    opsf.Fetched.PLATFORM_POLICIES: "policies, from the tool's platform",
    opsf.Fetched.IMAGE_DIGEST: (
        "the digest of the image reference submitted as the scan target: one "
        "manifest read, no layer (utils/image_digest_resolver.py)"
    ),
    opsf.Fetched.MODULE_SOURCES: (
        "the source of each Terraform module the scanned repository's files name (a "
        "registry module, an archive, or a git address), declared by trivy-repo and "
        "by the built-in trivy"
    ),
    opsf.Fetched.PACKAGE_DOWNLOADS: (
        "every dependency the scanned manifest names, downloaded by guarddog's verify"
    ),
}
#: The two fetches that ask for resources the scanned repository names. A ``git::``
#: module source runs the host's git against the address the repository chose, and
#: ``verify`` downloads whatever the manifest lists. The derivation does not read
#: them, and the table does not list the packages that declare them:
#: ``ash_trivy_plugins`` (``MODULE_SOURCES``) and ``ash_guarddog_plugins``
#: (``PACKAGE_DOWNLOADS``).
_FETCHES_THE_REPOSITORY_NAMES = (
    opsf.Fetched.MODULE_SOURCES,
    opsf.Fetched.PACKAGE_DOWNLOADS,
)
#: What the derivation reads, in the order it reads it.
_SENDING_FETCHES = tuple(_FETCHED_SENDS)
#: The key a reporter's ``sends_off_host`` goes under in a package's declared sends.
_REPORTER_SENDS = "sends_off_host"
#: For each kind of declared send, the words a table text may name it with. A text
#: must hold one of them for every kind its package declares, so a text that stopped
#: saying what the package sends, or never said what a new declaration adds, fails.
_SEND_WORDS = {
    _REPORTER_SENDS: ("findings",),
    opsf.Fetched.SOURCE_UPLOAD.value: ("scanned source", "scanned files"),
    opsf.Fetched.PACKAGE_METADATA.value: ("looks packages up", "npm audit"),
    opsf.Fetched.ISSUER_VERIFICATION.value: ("credentials",),
    opsf.Fetched.VENDOR_REPORT.value: ("error-report", "telemetry"),
}

#: Run in a subprocess, because loading a plugin package registers its plugins for
#: the rest of the process: what each package named by ``argv[2:]``, or every package
#: under ``automated_security_helper.plugin_modules`` when none is named, lists and
#: declares. ``argv[1]`` is a ``os.pathsep``-separated list of directories to put on
#: ``sys.path`` first (empty for none). Per package, as JSON: ``reporters`` (the
#: modules of its reporters and event handlers, for the import walk), ``scanners``,
#: ``network_scanners`` (those that ask the sandbox for a network, and whether each
#: is handed a credential), ``sending_reporters`` (the reporters that set
#: ``sends_off_host``) and ``network_rows`` (each scanner's declared fetch kind and
#: fetches, or None for a scanner that declares no operational facets).
_DECLARATIONS_PROBE = """
import importlib, json, os, pkgutil, sys

import automated_security_helper.plugin_modules as pm
from automated_security_helper.base.plugin_config import plugin_config_key
from automated_security_helper.base.scanner_operational_facets import (
    declared_operational_facets,
)
from automated_security_helper.utils.sandbox.policy import SandboxRequirements

if sys.argv[1]:
    sys.path[0:0] = sys.argv[1].split(os.pathsep)


def describe(module):
    handlers = getattr(module, "ASH_EVENT_HANDLERS", {}) or {}
    scanners = list(getattr(module, "ASH_SCANNERS", []))
    reporters = list(getattr(module, "ASH_REPORTERS", []))
    needs = {
        plugin_config_key(c): getattr(c, "sandbox_requirements", None) for c in scanners
    }
    rows = {}
    for cls in scanners:
        facets = declared_operational_facets(cls)
        rows[plugin_config_key(cls)] = None if facets is None else {
            "fetch_kind": facets.network.fetch_kind.value,
            "fetches": [fetched.value for fetched in facets.network.fetches],
        }
    return {
        "reporters": sorted(
            {c.__module__ for c in reporters}
            | {f.__module__ for fs in handlers.values() for f in fs}),
        "scanners": sorted(needs),
        # A scanner that decides per instance (a property) reads as None: networked
        # and not known to be without a credential.
        "network_scanners": {
            key: bool(need.env_names)
            if isinstance(need, SandboxRequirements) else None
            for key, need in needs.items()
            if not isinstance(need, SandboxRequirements)
            or need.network or need.network_requires_grant},
        "sending_reporters": sorted(
            plugin_config_key(c) for c in reporters
            if getattr(c, "sends_off_host", False) is True),
        "network_rows": rows,
    }


names = sys.argv[2:] or [
    pm.__name__ + "." + info.name for info in pkgutil.iter_modules(pm.__path__)]
print(json.dumps({name: describe(importlib.import_module(name)) for name in names}))
"""


def _module_file(name: str, repo: Path) -> Path:
    relative = Path(*name.split("."))
    package = repo / relative / "__init__.py"
    return package if package.is_file() else (repo / relative).with_suffix(".py")


def _imports_and_calls(path: Path, package: str) -> Tuple[Set[str], Set[str]]:
    """Absolute names ``path`` imports, relative imports resolved, and dotted calls."""
    names: Set[str] = set()
    calls: Set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = package.split(".")
                parent = ".".join(parts[: len(parts) - node.level + 1])
                base = f"{parent}.{base}" if base else parent
            members = {alias.name for alias in node.names}
            if members <= _CONNECTIONLESS_IMPORTS.get(base, set()):
                continue
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and isinstance(
                node.func.value, ast.Name
            ):
                calls.add(f"{node.func.value.id}.{node.func.attr}")
            elif isinstance(node.func, ast.Name):
                calls.add(node.func.id)
    return names, calls


def _matches(name: str, roots: Set[str]) -> bool:
    return any(name == root or name.startswith(root + ".") for root in roots)


def _reached(module: str, repo: Path = REPO) -> Dict[str, Set[str]]:
    """What ``module`` and the modules it reaches use: ``network``, ``processes``
    and ``dynamic`` (an import chosen at run time, or ctypes/cffi).

    Each set holds the names of the modules that use it; ``modules`` holds every
    module of the package the walk opened.
    """
    found: Dict[str, Set[str]] = {
        "network": set(),
        "processes": set(),
        "dynamic": set(),
        "modules": set(),
    }
    seen: Set[str] = set()
    pending = [module]
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        path = _module_file(name, repo)
        if not path.is_file():
            continue
        found["modules"].add(name)
        package = name if path.name == "__init__.py" else name.rpartition(".")[0]
        imported, calls = _imports_and_calls(path, package)
        if any(_matches(i, _NETWORK_MODULES) for i in imported):
            found["network"].add(name)
        if any(_matches(i, _PROCESS_MODULES) for i in imported) or (
            calls & _PROCESS_CALLS
        ):
            found["processes"].add(name)
        if calls & _DYNAMIC_IMPORT_CALLS or any(
            _matches(i, _NATIVE_MODULES) for i in imported
        ):
            found["dynamic"].add(name)
        pending.extend(i for i in imported if i.startswith(_FOLLOWED))
    return found


def _declared_sends(record: Dict[str, Any]) -> Dict[str, List[str]]:
    """What one package's plugins declare that sends something off the host, as
    ``{kind of send: the plugins that declare it}``; empty when they declare none.

    A reporter declares it with ``sends_off_host``. A scanner declares it in the
    network row of its operational facets: ``SOURCE_UPLOAD`` under a service upload
    (the row refuses either without the other), ``PACKAGE_METADATA``,
    ``ISSUER_VERIFICATION`` or ``VENDOR_REPORT``. A scanner with no row declares
    nothing here, and the test below refuses a shipped scanner that has none.
    """
    sends: Dict[str, List[str]] = {}
    for key in record["sending_reporters"]:
        sends.setdefault(_REPORTER_SENDS, []).append(key)
    for key, row in record["network_rows"].items():
        if row is None:
            continue
        for fetched in _SENDING_FETCHES:
            if fetched.value not in row["fetches"]:
                continue
            if (
                fetched is opsf.Fetched.SOURCE_UPLOAD
                and row["fetch_kind"] != opsf.FetchKind.SERVICE_UPLOAD.value
            ):
                continue
            sends.setdefault(fetched.value, []).append(key)
    return sends


def _derived_off_host_packages(
    records: Dict[str, Dict[str, Any]],
) -> Dict[str, Dict[str, List[str]]]:
    """``{package: what its plugins declare}`` for each plugin package outside
    ``ash_builtin`` whose plugins declare a send off the host.

    ``ash_builtin`` is out of scope: ``load_internal_plugins`` loads that package on
    every scan, so a config naming it adds nothing.
    """
    derived: Dict[str, Dict[str, List[str]]] = {}
    for package, record in records.items():
        if package == BUILTIN:
            continue
        sends = _declared_sends(record)
        if sends:
            derived[package] = sends
    return derived


def _table_differences(declared: Iterable[str]) -> Tuple[Set[str], Set[str]]:
    """The two directions of the comparison: the packages in ``declared`` that the
    table lacks, and the packages the table lists that ``declared`` lacks."""
    declared_set, listed = set(declared), set(OFF_HOST_PLUGIN_PACKAGES)
    return declared_set - listed, listed - declared_set


def _probe(
    cwd: Path, *packages: str, paths: Iterable[Path] = ()
) -> Dict[str, Dict[str, Any]]:
    """``_DECLARATIONS_PROBE``'s answer for ``packages``, or for every plugin package
    ASH ships when none is named, from a child with ``paths`` first on its path."""
    result = subprocess.run(  # nosec B603 - fixed argv: this interpreter, literal probe
        [
            sys.executable,
            "-c",
            importing_this_checkout(_DECLARATIONS_PROBE),
            os.pathsep.join(str(path) for path in paths),
            *packages,
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
        timeout=600,
    )
    return json.loads(result.stdout.strip().splitlines()[-1])


@pytest.fixture(scope="module")
def shipped_declarations(tmp_path_factory) -> Dict[str, Dict[str, Any]]:
    """What every plugin package ASH ships lists and declares, read once per module."""
    return _probe(tmp_path_factory.mktemp("declarations"))


@pytest.mark.integration
def test_every_plugin_package_that_sends_data_off_the_host_is_listed(
    shipped_declarations,
):
    """The table equals the packages whose plugins declare a send off the host.

    Derived from the plugins' own declarations: a plugin package outside
    ``ash_builtin`` is off-host when a reporter in its ``ASH_REPORTERS`` sets
    ``sends_off_host``, or a scanner in its ``ASH_SCANNERS`` declares, in the network
    row of its operational facets, ``SOURCE_UPLOAD`` under a service upload,
    ``PACKAGE_METADATA``, ``ISSUER_VERIFICATION`` or ``VENDOR_REPORT``. The table has
    to equal that set, both ways: a package that declares a send and is not listed is
    one a delivered config can load, and a listed package that declares none is an
    entry nothing keeps true. ASH turns some of those sends off (kics, and
    dependency-check's telemetry); the row declares them anyway, and the package stays
    listed as a second layer.

    A fetch the derivation does not read is not a send of data from the scan. Two of
    them ask for resources the scanned repository names: ``ash_trivy_plugins`` declares
    ``MODULE_SOURCES`` and ``ash_guarddog_plugins`` declares ``PACKAGE_DOWNLOADS``, and
    the table does not list either package (see ``_FETCHES_THE_REPOSITORY_NAMES``).

    The import walk and the sandbox declarations stay as cross-checks of the
    declarations: a reporter that reaches the network by an import sets
    ``sends_off_host``, and a scanner that asks the sandbox for a network declares
    what it sends or is reviewed in ``_REVIEWED_NETWORK_SCANNERS``. ash_builtin's
    scanners are not derived, because that package is loaded on every scan.

    Loaded in a subprocess, because loading a plugin package registers its
    plugins for the rest of the process.
    """
    in_process = shipped_declarations
    assert BUILTIN in in_process
    derived = _derived_off_host_packages(in_process)
    missing, stale = _table_differences(derived)
    declared_by_missing = {package: derived[package] for package in sorted(missing)}
    assert not missing, (
        "plugin packages whose plugins declare a send off the host and that "
        f"OFF_HOST_PLUGIN_SENDS lacks: {declared_by_missing}"
    )
    assert not stale, (
        f"OFF_HOST_PLUGIN_SENDS lists {sorted(stale)}, whose plugins declare no send "
        "off the host: declare it (sends_off_host, or the network row of the "
        "scanner's operational facets), or drop the entry"
    )
    # The denominator: every scanner a shipped package lists has an operational row,
    # so a missing row is never read as "sends nothing".
    unread = sorted(
        f"{package}: {key}"
        for package, record in in_process.items()
        for key, row in record["network_rows"].items()
        if row is None
    )
    assert not unread, f"scanners that declare no operational facets: {unread}"
    # No alpha package declares a send of data from the scan. Two of them declare a
    # fetch from resources the scanned repository names (``ash_trivy_plugins``:
    # MODULE_SOURCES; ``ash_guarddog_plugins``: PACKAGE_DOWNLOADS), which the
    # derivation does not read.
    assert not set(derived) & set(ALPHA)

    reporting: Set[str] = set()
    networked: Set[str] = set()
    reviewed: Dict[str, Optional[bool]] = {}
    unreviewed: Dict[str, Set[str]] = {}
    for package, found in in_process.items():
        for module in found["reporters"]:
            reached = _reached(module)
            if reached["network"]:
                reporting.add(package)
            launching = reached["processes"] - set(_REVIEWED_LOCAL_PROCESSES)
            dynamic = reached["dynamic"] - set(_REVIEWED_DYNAMIC_IMPORTS)
            if (launching or dynamic) and package not in OFF_HOST_PLUGIN_PACKAGES:
                unreviewed.setdefault(package, set()).update(launching | dynamic)
        if package == BUILTIN:
            continue
        for scanner, credential in found["network_scanners"].items():
            if scanner in _REVIEWED_NETWORK_SCANNERS:
                reviewed[scanner] = credential
            else:
                networked.add(package)
    # The walks are alive: they find what they have always found.
    assert AWS in reporting
    assert {SNYK, DEPENDENCY_CHECK, GGSHIELD} <= networked
    # And what they find is declared.
    assert reporting <= set(derived), sorted(reporting - set(derived))
    assert networked <= set(derived), sorted(networked - set(derived))
    # Each reviewed scanner still asks for a network, and none is handed a credential.
    assert reviewed == dict.fromkeys(_REVIEWED_NETWORK_SCANNERS, False)
    assert not unreviewed


@pytest.mark.integration
def test_each_text_names_the_sends_its_plugins_declare(shipped_declarations):
    """The table's text for a package says what its plugins declare.

    For every kind of send a package declares, its text holds one of the words
    ``_SEND_WORDS`` gives for that kind, so a text that stopped saying what the
    package sends, or never said what a new declaration added, fails: the warning a
    refused entry gets is the text.
    """
    derived = _derived_off_host_packages(shipped_declarations)
    assert derived, "the derivation found no package: the probe read nothing"
    for package, sends in derived.items():
        text = OFF_HOST_PLUGIN_SENDS.get(package, "")
        for kind, plugins in sends.items():
            assert any(word in text for word in _SEND_WORDS[kind]), (
                f"{package}: {sorted(plugins)} declare {kind}, and the text names it "
                f"with none of {_SEND_WORDS[kind]}: {text!r}"
            )


@pytest.mark.unit
def test_every_declared_send_has_words_a_text_may_name_it_with():
    assert set(_SEND_WORDS) == {_REPORTER_SENDS, *(f.value for f in _SENDING_FETCHES)}
    assert all(_SEND_WORDS.values())


def _classification_gaps(
    members: Iterable[str], sends: Iterable[str], not_sends: Iterable[str]
) -> Tuple[Set[str], Set[str]]:
    """The members that neither mapping names, and the members that both name."""
    sent, fetched = set(sends), set(not_sends)
    return set(members) - sent - fetched, sent & fetched


@pytest.mark.unit
def test_every_fetched_member_is_classified_as_a_send_or_not():
    """Each ``Fetched`` member is in ``_FETCHED_SENDS`` or in ``_FETCHED_NOT_SENDS``, and
    in only one of them.

    The derivation reads ``_SENDING_FETCHES``, the keys of the first mapping, so a
    member that sends and is in neither would never be derived, and a package that
    declares it would stay out of the table with every other test green. A member added
    to the vocabulary fails here until it is placed, and a member in both fails too.
    """
    members = [member.value for member in opsf.Fetched]
    assert members, "the vocabulary lists no member: the check read nothing"
    neither, both = _classification_gaps(
        members,
        (fetched.value for fetched in _FETCHED_SENDS),
        (fetched.value for fetched in _FETCHED_NOT_SENDS),
    )
    assert not neither, f"Fetched members that are neither a send nor not: {neither}"
    assert not both, f"Fetched members that are both a send and not: {both}"
    assert all(_FETCHED_SENDS.values()) and all(_FETCHED_NOT_SENDS.values())


@pytest.mark.unit
def test_the_classification_check_reports_a_member_in_neither_mapping_or_in_both():
    """Control: the check above reports a member the vocabulary gained that neither
    mapping names, and one that both name, and reports nothing for the shipped
    classification."""
    members = [member.value for member in opsf.Fetched]
    sends = [fetched.value for fetched in _FETCHED_SENDS]
    not_sends = [fetched.value for fetched in _FETCHED_NOT_SENDS]
    assert _classification_gaps(members, sends, not_sends) == (set(), set())
    assert _classification_gaps([*members, "new_kind"], sends, not_sends) == (
        {"new_kind"},
        set(),
    )
    vuln_db = opsf.Fetched.VULN_DB.value
    assert _classification_gaps(members, [*sends, vuln_db], not_sends) == (
        set(),
        {vuln_db},
    )


@pytest.mark.unit
def test_the_two_fetches_the_repository_names_are_classified_as_fetches():
    """The two fetches that ask for resources the scanned repository names are in
    ``_FETCHED_NOT_SENDS``: the derivation does not read them, and the table does not
    list the packages that declare them. A member moved into ``_FETCHED_SENDS`` fails
    here until the text that names the two fetches as outside the derivation changes."""
    assert _FETCHES_THE_REPOSITORY_NAMES, "no fetch is named: the check read nothing"
    assert set(_FETCHES_THE_REPOSITORY_NAMES) <= set(_FETCHED_NOT_SENDS)


@pytest.mark.integration
def test_the_packages_that_declare_a_fetch_the_repository_names_are_not_in_the_table(
    shipped_declarations,
):
    """Outside ``ash_builtin``, the packages whose scanners declare ``MODULE_SOURCES``
    or ``PACKAGE_DOWNLOADS`` are ``ash_trivy_plugins`` and ``ash_guarddog_plugins``,
    and the table lists neither. A third package that declares either fetch, or one of
    these two that stopped, fails here until the text that names them changes."""
    named = {fetched.value for fetched in _FETCHES_THE_REPOSITORY_NAMES}
    declaring = {
        package
        for package, record in shipped_declarations.items()
        if package != BUILTIN
        for row in record["network_rows"].values()
        if row is not None and named & set(row["fetches"])
    }
    assert declaring == {TRIVY, GUARDDOG}, sorted(declaring)
    assert not declaring & set(OFF_HOST_PLUGIN_PACKAGES), sorted(declaring)


@pytest.mark.unit
def test_neither_excluded_package_is_off_by_default_and_operator_only():
    """What the comment on ``OFF_HOST_PLUGIN_SENDS`` says about the two packages the
    table leaves out, held to the code.

    The comment gives the reason they are not listed: the derivation does not read a
    fetch of a resource the scanned repository names. It does not claim they are off
    by default and only the operator can turn them on, because neither is:

    * guarddog's ``verify`` is off by default, and an MCP client's config cannot turn
      it on (it is among the paths a client may not write), but no table of options
      only the operator may set lists it, so the scanned repository's own config can
      set it: guarddog has no entry in ``OPERATOR_ONLY_SCANNER_OPTIONS``. Under
      ``--sandbox`` the run has no network, so it downloads nothing; without the
      sandbox it does;
    * trivy-repo's module fetch is part of the default scan: its default scanner set
      holds ``misconfig``, whose online scan asks for the modules the repository names;
      a client may not change the set, and again the repository's own config may.

    A reader who took the exclusion for a default-off, operator-only rule would be
    wrong for both. Whether either package joins the table is the table owner's
    decision; this test holds the statements the comment makes, not the decision.
    """
    from automated_security_helper.config.client_config_policy import (
        SHIPPED_DEFAULT_DENIED_PATHS,
    )
    from automated_security_helper.config.operator_only_options import (
        OPERATOR_ONLY_SCANNER_OPTIONS,
    )
    from automated_security_helper.plugin_modules.ash_guarddog_plugins.guarddog_scanner import (
        GuardDogScannerConfigOptions,
    )
    from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
        TrivyRepoScannerConfigOptions,
    )

    denied_to_a_client = SHIPPED_DEFAULT_DENIED_PATHS[-1]

    # guarddog: off by default, closed to a client, open to the repository's config.
    assert GuardDogScannerConfigOptions.model_fields["verify"].default is False
    assert "/scanners/guarddog/options/verify" in denied_to_a_client
    assert "guarddog" not in OPERATOR_ONLY_SCANNER_OPTIONS

    # trivy-repo: on by default, closed to a client, open to the repository's config.
    default_scanners = TrivyRepoScannerConfigOptions.model_fields["scanners"].default
    assert "misconfig" in default_scanners, default_scanners
    assert "/scanners/trivy-repo/options/scanners" in denied_to_a_client
    assert "trivy-repo" not in OPERATOR_ONLY_SCANNER_OPTIONS

    # Neither package is in the table, whatever the above says of its defaults.
    assert TRIVY not in OFF_HOST_PLUGIN_PACKAGES
    assert GUARDDOG not in OFF_HOST_PLUGIN_PACKAGES


#: The test-only scanners the control plants, one per package: the fetch kind and
#: fetches the network row declares, and whether the derivation has to flag the
#: package. The first four each declare one kind of send the derivation reads. The
#: last two declare nothing it reads: the three fetches trivy-repo's row declares
#: (a vulnerability database and a bundle of checks, whose requests carry nothing from
#: the scan, and module sources, which ask for resources the scanned repository
#: names), and no fetch. The derivation does not read any of the three.
_PLANTED_SCANNERS: Dict[str, Tuple[opsf.FetchKind, Tuple[opsf.Fetched, ...], bool]] = {
    "ash_planted_upload_plugins": (
        opsf.FetchKind.SERVICE_UPLOAD,
        (opsf.Fetched.SOURCE_UPLOAD,),
        True,
    ),
    "ash_planted_lookup_plugins": (
        opsf.FetchKind.CONTENT_FETCH,
        (opsf.Fetched.PACKAGE_METADATA,),
        True,
    ),
    "ash_planted_verify_plugins": (
        opsf.FetchKind.CONTENT_FETCH,
        (opsf.Fetched.ISSUER_VERIFICATION,),
        True,
    ),
    "ash_planted_report_plugins": (
        opsf.FetchKind.CONTENT_FETCH,
        (opsf.Fetched.VENDOR_REPORT,),
        True,
    ),
    "ash_planted_content_plugins": (
        opsf.FetchKind.CONTENT_FETCH,
        (
            opsf.Fetched.VULN_DB,
            opsf.Fetched.CHECKS_BUNDLE,
            opsf.Fetched.MODULE_SOURCES,
        ),
        False,
    ),
    "ash_planted_quiet_plugins": (opsf.FetchKind.NONE, (), False),
}
#: The test-only reporters the control plants: the value of ``sends_off_host``, which
#: is also whether the derivation has to flag the package.
_PLANTED_REPORTERS: Dict[str, bool] = {
    "ash_planted_sending_reporter_plugins": True,
    "ash_planted_local_reporter_plugins": False,
}
#: A scanner that keeps the conformance fixture's register row (the smallest one that
#: validates, tests/unit/plugin_conformance) and replaces its network row.
_PLANTED_SCANNER = """
from ash_fixture_plugin.scanner import FixtureScanner

from automated_security_helper.base import scanner_operational_facets as opsf

NETWORK = opsf.NetworkFacet.model_validate_json({row!r})


class PlantedScanner(FixtureScanner):
    operational_facets = FixtureScanner.operational_facets.model_copy(
        update={{"network": NETWORK}}
    )


ASH_SCANNERS = [PlantedScanner]
"""
_PLANTED_REPORTER = """
class PlantedReporter:
    sends_off_host = {declared}


ASH_REPORTERS = [PlantedReporter]
"""


def _planted_network_row(
    kind: opsf.FetchKind, fetches: Tuple[opsf.Fetched, ...]
) -> opsf.NetworkFacet:
    """A valid network row for ``kind`` and ``fetches``, built in this process, so
    the vocabulary's own validator vouches for it before it is planted."""
    uploading = kind is opsf.FetchKind.SERVICE_UPLOAD
    return opsf.NetworkFacet(
        fetch_kind=kind,
        fetches=fetches,
        prefetch=(),
        offline_outcome=(
            opsf.OfflineOutcome.NOT_RUN if uploading else opsf.OfflineOutcome.UNCHANGED
        ),
        offline_reason="a planted upload is skipped offline" if uploading else None,
        offline_strategy=(
            OfflineStrategy.SKIP_OFFLINE if uploading else OfflineStrategy.BUNDLED
        ),
        sandbox_network=(
            opsf.SandboxNetwork.NONE
            if kind is opsf.FetchKind.NONE
            else opsf.SandboxNetwork.ONLINE
        ),
        source="a test-only row",
    )


def _plant_packages(root: Path) -> Dict[str, bool]:
    """Write one test-only plugin package per planted case under ``root``, and answer
    ``{package: whether the derivation has to flag it}``."""
    expected: Dict[str, bool] = {}
    sources: Dict[str, str] = {}
    for package, (kind, fetches, flagged) in _PLANTED_SCANNERS.items():
        row = _planted_network_row(kind, fetches)
        sources[package] = _PLANTED_SCANNER.format(row=row.model_dump_json())
        expected[package] = flagged
    for package, declared in _PLANTED_REPORTERS.items():
        sources[package] = _PLANTED_REPORTER.format(declared=declared)
        expected[package] = declared
    for package, source in sources.items():
        (root / package).mkdir()
        (root / package / "__init__.py").write_text(source, encoding="utf-8")
    return expected


@pytest.mark.unit
def test_the_planted_scanners_agree_with_the_classification():
    """A planted scanner is flagged exactly when it declares a send, so the control
    moves with the classification: a member moved between the two mappings fails here
    until the planted scanner that declares it changes. The flagged scanners declare
    every send between them, so a send added to the vocabulary needs a planted scanner
    before this passes, and the unflagged ones include a fetch the repository names."""
    for package, (_kind, fetches, flagged) in _PLANTED_SCANNERS.items():
        declares_a_send = any(fetched in _FETCHED_SENDS for fetched in fetches)
        assert flagged == declares_a_send, package
    planted_sends = {
        fetched
        for _kind, fetches, flagged in _PLANTED_SCANNERS.values()
        if flagged
        for fetched in fetches
    }
    assert planted_sends == set(_FETCHED_SENDS), sorted(planted_sends)
    unflagged = {
        fetched
        for _kind, fetches, flagged in _PLANTED_SCANNERS.values()
        if not flagged
        for fetched in fetches
    }
    assert unflagged & set(_FETCHES_THE_REPOSITORY_NAMES), sorted(unflagged)


@pytest.mark.integration
def test_the_derivation_flags_a_planted_plugin_the_table_lacks(
    tmp_path, shipped_declarations
):
    """Control: a test-only plugin that declares a send, in a package the table lacks,
    is flagged, and the comparison the test above makes fails on it unless it is set
    aside.

    Each planted package is read by the probe that reads the shipped ones. A scanner
    that declares ``SOURCE_UPLOAD``, ``PACKAGE_METADATA``, ``ISSUER_VERIFICATION`` or
    ``VENDOR_REPORT``, and a reporter that sets ``sends_off_host``, must each be
    derived, as the kind of send it declares. A scanner that declares only the three
    fetches trivy-repo declares (``VULN_DB``, ``CHECKS_BUNDLE`` and ``MODULE_SOURCES``,
    the last of which asks for resources the scanned repository names), one with no
    fetch, and a reporter that leaves ``sends_off_host`` False must not be.
    """
    planted_root = tmp_path / "planted"
    planted_root.mkdir()
    expected = _plant_packages(planted_root)

    records = _probe(tmp_path, *expected, paths=(planted_root, FIXTURE_PLUGIN))

    assert set(records) == set(expected), sorted(records)
    derived = _derived_off_host_packages({**shipped_declarations, **records})
    flagged = {package for package in expected if package in derived}
    assert flagged == {package for package, must in expected.items() if must}, derived
    for package, (_kind, fetches, must) in _PLANTED_SCANNERS.items():
        if must:
            assert set(derived[package]) == {f.value for f in fetches}, derived[package]
    for package, declared in _PLANTED_REPORTERS.items():
        if declared:
            assert set(derived[package]) == {_REPORTER_SENDS}, derived[package]
    # Not set aside, the planted packages fail the comparison: they declare a send
    # and the table lacks them. Set aside, the comparison is what it is without them.
    missing, stale = _table_differences(derived)
    assert flagged <= missing, (sorted(flagged), sorted(missing))
    set_aside = _derived_off_host_packages(shipped_declarations)
    assert _table_differences(set_aside) == (missing - flagged, stale)


@pytest.mark.unit
def test_the_walk_follows_shared_helpers_and_sees_processes(tmp_path):
    """A reporter reaching the network or a process through utils is seen."""
    root = tmp_path / "repo"
    plugin = root / "automated_security_helper" / "plugin_modules" / "probe"
    utils = root / "automated_security_helper" / "utils"
    plugin.mkdir(parents=True)
    utils.mkdir(parents=True)
    (plugin / "__init__.py").write_text("")
    (plugin / "reporter.py").write_text(
        "from automated_security_helper.utils import sender, runner\n"
    )
    (utils / "sender.py").write_text("import requests\n")
    (utils / "runner.py").write_text("from os import system\nsystem('true')\n")
    (utils / "loader.py").write_text(
        "import importlib\nimportlib.import_module('requests')\n"
    )
    (plugin / "other.py").write_text(
        "from automated_security_helper.utils import loader\n"
        "from concurrent.futures import ProcessPoolExecutor\n"
    )
    (plugin / "low.py").write_text("from _socket import gethostbyname\nimport posix\n")
    (plugin / "native.py").write_text("import ctypes\n")
    (plugin / "paths.py").write_text("from urllib.request import url2pathname\n")
    (plugin / "fetch.py").write_text(
        "from urllib.request import url2pathname, urlopen\n"
    )

    reached = _reached("automated_security_helper.plugin_modules.probe.reporter", root)

    assert reached["network"] == {"automated_security_helper.utils.sender"}
    assert reached["processes"] == {"automated_security_helper.utils.runner"}
    other = _reached("automated_security_helper.plugin_modules.probe.other", root)
    assert other["dynamic"] == {"automated_security_helper.utils.loader"}
    assert other["processes"] == {
        "automated_security_helper.plugin_modules.probe.other"
    }
    low = _reached("automated_security_helper.plugin_modules.probe.low", root)
    assert low["network"] == {"automated_security_helper.plugin_modules.probe.low"}
    assert low["processes"] == {"automated_security_helper.plugin_modules.probe.low"}
    native = _reached("automated_security_helper.plugin_modules.probe.native", root)
    assert native["dynamic"] == {
        "automated_security_helper.plugin_modules.probe.native"
    }
    # A path conversion taken alone from a network module is not network use;
    # any other name from that module still is.
    paths = _reached("automated_security_helper.plugin_modules.probe.paths", root)
    assert paths["network"] == set()
    fetch = _reached("automated_security_helper.plugin_modules.probe.fetch", root)
    assert fetch["network"] == {"automated_security_helper.plugin_modules.probe.fetch"}


@pytest.mark.unit
def test_the_staleness_probes_share_the_refreshs_paths_without_reaching_it():
    """The reporters reach utils/content_db_staleness, which shares the empty tool
    config with utils/content_db_refresh through utils/content_db_shared. That
    module imports the standard library only, so the walk from the probes reaches
    it and finds nothing to review there, and never reaches the database updates."""
    shared = "automated_security_helper.utils.content_db_shared"
    imported, calls = _imports_and_calls(
        _module_file(shared, REPO), "automated_security_helper.utils"
    )
    assert not {
        name for name in imported if name.startswith("automated_security_helper")
    }

    assert _reached(shared) == {
        "network": set(),
        "processes": set(),
        "dynamic": set(),
        "modules": {shared},
    }
    probes = _reached("automated_security_helper.utils.content_db_staleness")
    assert shared in probes["modules"]
    assert "automated_security_helper.utils.content_db_refresh" not in probes["modules"]


# Run in a subprocess: the report() of every built-in reporter outside
# OFF_HOST_PLUGIN_PACKAGES on the fixture scan the snapshot tests use, with
# creating a non-Unix socket, resolving a name and starting a process replaced by
# a recorder that raises. The static walk above reads imports; this catches what
# it cannot see, such as a module imported by name or a library that connects.
_RUN_REPORTERS_GUARDED = """
import json, os, socket, subprocess, sys

# The recorders go in before anything else is imported, so a module that binds
# `from socket import gethostbyname` or `from os import system` at import gets the
# recorder. They pass calls through until armed, which is only while a reporter's
# report() or the control runs.
armed = [False]
attempts = {"network": [], "processes": []}

def refuse(kind, what):
    attempts[kind].append(what)
    raise OSError("refused by the test")

def guard(kind, what, original):
    def guarded(*args, **kwargs):
        if armed[0]:
            refuse(kind, what)
        return original(*args, **kwargs)
    return guarded

# Any socket that is not a Unix socket, so TCP, UDP and raw sockets alike, and
# every name lookup.
original_socket_init = socket.socket.__init__
def guarded_socket_init(self, family=-1, type=-1, proto=-1, fileno=None):
    if armed[0] and fileno is None and family != socket.AF_UNIX:
        refuse("network", f"socket family {family}")
    original_socket_init(self, family, type, proto, fileno)
socket.socket.__init__ = guarded_socket_init
import _socket
for module in (socket, _socket):
    for name in ("create_connection", "getaddrinfo", "gethostbyname",
                 "gethostbyname_ex", "gethostbyaddr", "getnameinfo"):
        if hasattr(module, name):
            setattr(module, name, guard("network", name, getattr(module, name)))

original_popen_init = subprocess.Popen.__init__
def guarded_popen_init(self, args, *rest, **kwargs):
    if armed[0]:
        argv = args if isinstance(args, (list, tuple)) else [args]
        refuse("processes", os.path.basename(str(argv[0])))
    original_popen_init(self, args, *rest, **kwargs)
subprocess.Popen.__init__ = guarded_popen_init
import importlib
for module in (os, importlib.import_module(os.name)):  # os.name is posix or nt
    for name in dir(module):
        if name in ("system", "popen", "fork", "forkpty") or name.startswith(
            ("exec", "spawn", "posix_spawn")):
            setattr(module, name, guard("processes", "os." + name,
                                        getattr(module, name)))
try:
    import _posixsubprocess
    _posixsubprocess.fork_exec = guard(
        "processes", "fork_exec", _posixsubprocess.fork_exec)
except ImportError:
    pass

# Bound the way a module would bind them at import, before arming.
from socket import gethostbyname as early_bound_lookup
from os import system as early_bound_system
from _socket import gethostbyname as low_level_lookup
low_level_system = importlib.import_module(os.name).system

import pkgutil, tempfile
from pathlib import Path

out = {}

def record(key, run):
    attempts["network"].clear()
    attempts["processes"].clear()
    armed[0] = True
    try:
        result = run()
        error = None
    except Exception as e:
        result, error = None, type(e).__name__
    finally:
        armed[0] = False
    out[key] = {"network": list(attempts["network"]),
                "processes": sorted(attempts["processes"]), "error": error,
                "length": len(result) if isinstance(result, str) else 0}

# Importing the plugin packages outside OFF_HOST_PLUGIN_PACKAGES (argv[2]), armed
# and before anything else of ASH is imported, so their import-time code runs here.
plugin_dir = Path(sys.argv[1]) / "automated_security_helper" / "plugin_modules"
prefix = "automated_security_helper.plugin_modules."
local_packages = [prefix + i.name for i in pkgutil.iter_modules([str(plugin_dir)])
                  if i.ispkg and prefix + i.name not in sys.argv[2].split(",")]
preloaded = [name for name in sys.modules if name.startswith("automated_security_helper")]
record("imports", lambda: str([importlib.import_module(n) for n in local_packages]))
out["imports"]["packages"] = local_packages
out["imports"]["preloaded"] = preloaded

sys.path.insert(0, sys.argv[1])
from tests.snapshot.support.fixture_model import FIXTURE_REPO, build_fixture_model
from automated_security_helper.base.plugin_config import plugin_config_key
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.plugin_module_trust import off_host_package
from automated_security_helper.plugins import ash_plugin_manager
from automated_security_helper.plugins.loader import (
    load_additional_plugin_modules, load_internal_plugins)
import automated_security_helper.plugin_modules as pm

packages = [pm.__name__ + "." + i.name for i in pkgutil.iter_modules(pm.__path__)]

def control():
    for attempt in (
        lambda: socket.create_connection(("example.invalid", 443)),
        lambda: socket.gethostbyname("localhost"),
        lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM),
        lambda: early_bound_lookup("localhost"),
        lambda: subprocess.run(["true"]),
        lambda: os.system("true"),
        lambda: early_bound_system("true"),
        lambda: low_level_lookup("localhost"),
        lambda: low_level_system("true"),
    ):
        try:
            attempt()
        except OSError:
            pass
    socket.socketpair()  # a Unix socket pair is local, and allowed
    return "done"

record("control", control)
load_internal_plugins()
load_additional_plugin_modules(packages)
model = build_fixture_model(Path(tempfile.mkdtemp()))
for cls in sorted(ash_plugin_manager.plugin_modules("reporter"), key=plugin_config_key):
    if off_host_package(cls.__module__) is not None:
        continue
    with tempfile.TemporaryDirectory() as tmp:
        context = PluginContext(source_dir=Path(tmp) / "src",
                                output_dir=Path(tmp) / "out", config=AshConfig())
        def run_report(cls=cls, context=context):
            reporter = cls(context=context)
            if plugin_config_key(cls) == "asff":
                # The offline export refuses to run without these four options
                # (it reads no AWS state to fill them in), so it gets what an
                # `ash report --format asff` is given.
                options = reporter.config.options
                options.account_id = "123456789012"
                options.aws_region = "us-east-1"
                options.findings_scope = "guarded-run"
                options.scan_root = FIXTURE_REPO.as_posix()
            return reporter.report(model)
        record(plugin_config_key(cls), run_report)
        out[plugin_config_key(cls)]["module"] = cls.__module__
print(json.dumps(out))
"""


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="the recorders use POSIX process functions and a Unix socket pair",
)
@pytest.mark.integration
def test_no_reporter_outside_those_packages_connects_or_starts_a_process(tmp_path):
    from automated_security_helper.config.plugin_module_trust import (
        OFF_HOST_PLUGIN_PACKAGES,
        off_host_package,
    )

    result = subprocess.run(  # nosec B603 - fixed argv: this interpreter, literal probe
        [
            sys.executable,
            "-c",
            _RUN_REPORTERS_GUARDED,
            str(REPO),
            ",".join(OFF_HOST_PLUGIN_PACKAGES),
        ],
        env=checkout_env(),
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
        timeout=600,
    )
    runs = json.loads(result.stdout.strip().splitlines()[-1])

    control = runs.pop("control")
    imports = runs.pop("imports")
    # ASH itself was not imported yet, so every package's import ran armed.
    assert imports["preloaded"] == []
    assert f"{AWS.rpartition('.')[0]}.ash_builtin" in imports["packages"]
    assert not set(imports["packages"]) & set(OFF_HOST_PLUGIN_PACKAGES)
    assert (imports["error"], imports["network"], imports["processes"]) == (
        None,
        [],
        [],
    )
    assert control["error"] is None
    assert len(control["network"]) == 5, control
    assert control["processes"] == ["os.system"] * 3 + ["true"], control
    local = {k: v for k, v in runs.items() if off_host_package(v["module"]) is None}
    assert local == runs
    assert len(local) >= 15, sorted(local)
    assert {k: v["error"] for k, v in local.items() if v["error"]} == {}
    # Each produced its report, so none returned before reaching its own code.
    assert sorted(k for k, v in local.items() if not v["length"]) == []
    assert {
        k: (v["network"], v["processes"])
        for k, v in local.items()
        if v["network"] or v["processes"]
    } == {}
