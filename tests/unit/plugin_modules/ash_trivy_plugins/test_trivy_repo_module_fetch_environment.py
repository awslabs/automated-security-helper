# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""trivy-repo's Terraform module fetch starts its trivy children without credentials.

With the operator's ``fetch_terraform_modules`` on and ASH online, trivy downloads the
source of every module block the scanned ``.tf`` files name, with go-getter's default
getters (git, hg, http, s3, gcs and file), and its git getter runs the host's ``git``.
Both trivy children of that scan, the scan and its second, JSON run, start with:

- an environment built from an allowlist of ASH's own (``PATH``, the locale, the
  temporary directories, the CA bundles, proxies without credentials in them, and
  the operator's ``TRIVY_`` settings), never from the whole of it;
- ``HOME``, ``USERPROFILE``, ``APPDATA`` and ``LOCALAPPDATA`` naming a new, empty
  directory outside the scanned tree;
- git with no system or global configuration, no credential helper, no askpass
  program, no prompt, and an ssh command that uses no agent, key or configuration;
- the cloud SDKs' instance metadata lookup turned off.

The cells read the environment each child is handed where the spawn layer starts it
(``tests/utils/trivy_repo_fetch_scan.py``), after ``child_environ`` has added ASH's own
settings. A scan that leaves the Terraform checks out (the fetch off, or ASH offline
with the option on or off) keeps ASH's whole environment and gets none of the fetch's
settings.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List

import pytest

from automated_security_helper.utils.process_env import snapshot_environ
from automated_security_helper.utils.sandbox.policy import CREDENTIAL_MARKERS
from tests.utils.env_assertions import differing_names
from tests.utils.trivy_repo_fetch_scan import Child, build_scanner, git_block, run_scan

pytestmark = pytest.mark.unit

#: Written apart and joined, so no value below reads as a credential in a URL.
USERINFO = "planted-user" + ":" + "planted-secret"

#: Operator values the child must not receive, by name. Each name is left out of
#: the child's environment altogether.
ABSENT: Dict[str, str] = {
    "SSH_AUTH_SOCK": "/run/planted/agent.sock",
    "SSH_ASKPASS": "/opt/planted/ssh-askpass",
    "GIT_ASKPASS": "/opt/planted/git-askpass",
    "GIT_SSH": "/opt/planted/ssh-wrapper",
    "GIT_CONFIG_PARAMETERS": "'credential.helper=planted'",
    "PLANTED_API_TOKEN": "planted-token-value",
    "TRIVY_PLANTED_TOKEN": "planted-trivy-value",
    "TRIVY_PLANTED_REGISTRY": f"https://{USERINFO}@registry.invalid/path",
    "TF_TOKEN_registry_example_com": "planted-registry-value",
    "TF_CLI_CONFIG_FILE": "/opt/planted/terraformrc",
    "AWS_PROFILE": "planted-profile",
    "AWS_SHARED_CREDENTIALS_FILE": "/opt/planted/aws-credentials",
    "GOOGLE_APPLICATION_CREDENTIALS": "/opt/planted/gcp.json",
    "NETRC": "/opt/planted/netrc",
    "XDG_CONFIG_HOME": "/opt/planted/xdg",
    "HTTP_PROXY": f"http://{USERINFO}@proxy.invalid:3128",
    "http_proxy": f"http://{USERINFO}@proxy.invalid:3128",
    "ALL_PROXY": f"{USERINFO}@proxy.invalid:3128",
}

#: The credential helper the operator's git configuration block names.
PLANTED_HELPER = "store --file=/opt/planted/credentials"

#: Operator values the child gets ASH's own settings for instead: git's
#: configuration block and files, and the ssh command. No key or value of the block
#: equals the one ASH's own block holds at the same index, so a planted value that
#: reached the child cannot be mistaken for ASH's.
OVERRIDDEN: Dict[str, str] = {
    "GIT_CONFIG_COUNT": "3",
    "GIT_CONFIG_KEY_0": "core.sshCommand",
    "GIT_CONFIG_VALUE_0": "ssh -i /opt/planted/key",
    "GIT_CONFIG_KEY_1": "credential.helper",
    "GIT_CONFIG_VALUE_1": PLANTED_HELPER,
    "GIT_CONFIG_KEY_2": "core.askPass",
    "GIT_CONFIG_VALUE_2": "/opt/planted/askpass",
    "GIT_CONFIG_GLOBAL": "/opt/planted/gitconfig",
    "GIT_SSH_COMMAND": "ssh -i /opt/planted/key",
}

#: Operator values the allowlist keeps: the child gets them as they are.
KEPT: Dict[str, str] = {
    "HTTPS_PROXY": "http://proxy.invalid:3128",
    "NO_PROXY": "localhost,127.0.0.1",
    "SSL_CERT_FILE": "/opt/planted/ca-bundle.pem",
    "REQUESTS_CA_BUNDLE": "/opt/planted/ca-bundle.pem",
    "GIT_SSL_CAINFO": "/opt/planted/git-ca-bundle.pem",
    "TRIVY_NO_PROGRESS": "true",
    "LANG": "C.UTF-8",
    "LC_COLLATE": "C",
    "TZ": "UTC",
}

_SYSTEM = ("PATH", "LANG", "LANGUAGE", "TZ", "TMPDIR", "TEMP", "TMP")
_WINDOWS = ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
_CA_BUNDLES = (
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
)
_PROXIES = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)
#: What ASH sets for the fetch: a home of its own, git's settings and the
#: instance metadata switch.
_FETCH_SETTINGS = (
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_TERMINAL_PROMPT",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_COUNT",
    "AWS_EC2_METADATA_DISABLED",
)
#: Every name a fetch child may hold, and the prefixes it may hold more under.
ALLOWED_NAMES = frozenset(
    (*_SYSTEM, *_WINDOWS, *_CA_BUNDLES, *_PROXIES, *_FETCH_SETTINGS)
)
ALLOWED_PREFIXES = ("LC_", "TRIVY_", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")

#: A URL value with a user name and a password before its host.
USERINFO_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/@\s]*@")

#: The first child is the scan, the second its JSON run.
EACH_CHILD = pytest.mark.parametrize("which", [0, 1], ids=["scan", "second-run"])


@pytest.fixture(autouse=True)
def operator_home(monkeypatch, tmp_path) -> Path:
    """ASH online, trivy's file settings unset, and a home with git and ssh files.

    The home is also the operator's Windows profile: ``APPDATA`` and ``LOCALAPPDATA``
    name directories inside it. The test session sets ``AWS_EC2_METADATA_DISABLED``
    for every test; it is unset here, and so is ``GIT_TERMINAL_PROMPT``, so a child
    that has either was given it for the fetch.
    """
    monkeypatch.delenv("ASH_OFFLINE", raising=False)
    monkeypatch.delenv("AWS_EC2_METADATA_DISABLED", raising=False)
    monkeypatch.delenv("GIT_TERMINAL_PROMPT", raising=False)
    for name in ("TRIVY_CONFIG", "TRIVY_IGNOREFILE", "TRIVY_SECRET_CONFIG"):
        monkeypatch.delenv(name, raising=False)
    for name in list(os.environ):
        if name.startswith("GIT_CONFIG"):
            monkeypatch.delenv(name, raising=False)
    home = tmp_path / "operator-home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".gitconfig").write_text("[credential]\n\thelper = store\n")
    monkeypatch.setenv("HOME", home.as_posix())
    monkeypatch.setenv("USERPROFILE", home.as_posix())
    monkeypatch.setenv("APPDATA", (home / "AppData" / "Roaming").as_posix())
    monkeypatch.setenv("LOCALAPPDATA", (home / "AppData" / "Local").as_posix())
    return home


def plant(monkeypatch, *groups: Dict[str, str]) -> None:
    for group in groups:
        for name, value in group.items():
            monkeypatch.setenv(name, value)


def scan_with_fetch(monkeypatch, tmp_path, *planted: Dict[str, str]):
    """The scanner, and the children of its scan with the operator's fetch on."""
    plant(monkeypatch, *planted)
    scanner = build_scanner(tmp_path, fetch=True)
    children = run_scan(monkeypatch, scanner)
    assert len(children) == 2, "the scan and its second run were both started"
    return scanner, children


def reached(child: Child, planted: Dict[str, str]) -> List[str]:
    """The names whose planted value is in the child's environment."""
    return sorted(
        name for name, value in planted.items() if child.env.get(name) == value
    )


# ---------------------------------------------------------------------------
# The fetch on: what each child is handed
# ---------------------------------------------------------------------------


def test_a_fetch_scan_starts_the_scan_and_then_its_json_run(monkeypatch, tmp_path):
    _, children = scan_with_fetch(monkeypatch, tmp_path)

    assert [child.option("--format", "-f") for child in children] == ["sarif", "json"]


@EACH_CHILD
def test_a_fetch_child_gets_none_of_the_operators_credentials(
    monkeypatch, tmp_path, which
):
    _, children = scan_with_fetch(monkeypatch, tmp_path, ABSENT, OVERRIDDEN)
    child = children[which]

    assert sorted(name for name in ABSENT if name in child.env) == []
    assert reached(child, OVERRIDDEN) == []


@EACH_CHILD
def test_a_fetch_child_holds_only_allowlisted_names_and_values(
    monkeypatch, tmp_path, which
):
    _, children = scan_with_fetch(monkeypatch, tmp_path, ABSENT, OVERRIDDEN, KEPT)
    child = children[which]

    unexpected = sorted(
        name
        for name in child.env
        if name not in ALLOWED_NAMES and not name.startswith(ALLOWED_PREFIXES)
    )
    marked = sorted(
        name
        for name in child.env
        if any(marker in name.upper() for marker in CREDENTIAL_MARKERS)
    )
    with_userinfo = sorted(
        name for name, value in child.env.items() if USERINFO_URL.match(value)
    )
    assert unexpected == []
    assert marked == []
    assert with_userinfo == []


@EACH_CHILD
def test_a_fetch_childs_home_is_a_new_empty_directory_outside_the_tree(
    monkeypatch, tmp_path, operator_home, which
):
    scanner, children = scan_with_fetch(monkeypatch, tmp_path)
    env = children[which].env

    home = env.get("HOME")
    assert home is not None
    path = Path(os.path.realpath(home))
    tree = Path(os.path.realpath(scanner.context.source_dir))
    assert path.is_dir()
    assert list(path.iterdir()) == []
    assert path != Path(os.path.realpath(operator_home))
    assert tree not in path.parents
    assert env.get("USERPROFILE") == home


@EACH_CHILD
def test_a_fetch_childs_appdata_and_localappdata_are_its_new_home(
    monkeypatch, tmp_path, which
):
    _, children = scan_with_fetch(monkeypatch, tmp_path)
    env = children[which].env

    home = env.get("HOME")
    assert home is not None
    assert env.get("APPDATA") == home
    assert env.get("LOCALAPPDATA") == home


@EACH_CHILD
def test_a_fetch_childs_git_reads_no_configuration_and_asks_for_nothing(
    monkeypatch, tmp_path, which
):
    _, children = scan_with_fetch(monkeypatch, tmp_path, OVERRIDDEN)
    env = children[which].env

    assert env.get("GIT_CONFIG_NOSYSTEM") == "1"
    assert env.get("GIT_CONFIG_GLOBAL") == os.devnull
    assert env.get("GIT_TERMINAL_PROMPT") == "0"
    block = git_block(env)
    effective = {key.lower(): value for key, value in block}
    assert effective.get("credential.helper") == ""
    assert effective.get("core.askpass") == ""
    assert PLANTED_HELPER not in [value for _key, value in block]
    assert block[-3:] == [
        ("core.fsmonitor", "false"),
        ("core.hooksPath", "/dev/null"),
        ("safe.bareRepository", "explicit"),
    ]


@EACH_CHILD
def test_a_fetch_childs_git_starts_ssh_with_no_agent_key_or_configuration(
    monkeypatch, tmp_path, which
):
    _, children = scan_with_fetch(monkeypatch, tmp_path, OVERRIDDEN)

    command = children[which].env.get("GIT_SSH_COMMAND")

    assert command is not None
    assert command.split()[0] == "ssh"
    assert f"-F {os.devnull}" in command
    for setting in (
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "IdentityFile=none",
        "IdentityAgent=none",
        "GSSAPIAuthentication=no",
        "ControlPath=none",
    ):
        assert f"-o {setting}" in command, setting
    assert "planted" not in command


@EACH_CHILD
def test_a_fetch_childs_cloud_sdks_do_not_ask_the_instance_metadata_service(
    monkeypatch, tmp_path, which
):
    _, children = scan_with_fetch(monkeypatch, tmp_path)

    assert children[which].env.get("AWS_EC2_METADATA_DISABLED") == "true"


# ---------------------------------------------------------------------------
# The variables the allowlist keeps
# ---------------------------------------------------------------------------


@EACH_CHILD
def test_the_variables_the_allowlist_keeps_reach_the_child_as_they_are(
    monkeypatch, tmp_path, which
):
    _, children = scan_with_fetch(monkeypatch, tmp_path, KEPT)
    child = children[which]

    changed = sorted(
        name for name, value in KEPT.items() if child.env.get(name) != value
    )
    assert changed == []


@EACH_CHILD
def test_a_proxy_with_credentials_in_it_is_left_out_and_the_others_are_kept(
    monkeypatch, tmp_path, which
):
    _, children = scan_with_fetch(monkeypatch, tmp_path, ABSENT, KEPT)
    env = children[which].env

    assert "HTTP_PROXY" not in env
    assert "http_proxy" not in env
    assert "ALL_PROXY" not in env
    assert env.get("HTTPS_PROXY") == KEPT["HTTPS_PROXY"]
    assert env.get("NO_PROXY") == KEPT["NO_PROXY"]


# ---------------------------------------------------------------------------
# The Terraform checks left out: the environment is ASH's own, whole
# ---------------------------------------------------------------------------

#: What ``child_environ`` rewrites in every child, left out of the comparison with
#: the operator's environment: git's block, which ends with ASH's own entries.
REWRITTEN = ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")

#: The entries ``child_environ`` writes after a child's own git block.
GIT_SAFETY_ENTRIES = [
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("safe.bareRepository", "explicit"),
]

#: The settings only the fetch adds. The operator's environment holds none of them
#: here (``operator_home`` unsets them).
FETCH_ONLY = (
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TERMINAL_PROMPT",
    "AWS_EC2_METADATA_DISABLED",
)

#: The fetch off while online, and ASH offline with the fetch on or off.
CHECKS_LEFT_OUT = pytest.mark.parametrize(
    ("offline", "fetch", "started"),
    [(False, False, 2), (True, True, 1), (True, False, 1)],
    ids=["fetch-off", "offline", "offline-fetch-off"],
)


@CHECKS_LEFT_OUT
def test_with_the_terraform_checks_left_out_the_children_get_the_whole_environment(
    monkeypatch, tmp_path, operator_home, offline, fetch, started
):
    plant(monkeypatch, ABSENT, OVERRIDDEN, KEPT)
    if offline:
        monkeypatch.setenv("ASH_OFFLINE", "YES")
    parent = snapshot_environ()
    scanner = build_scanner(tmp_path, fetch=fetch)

    children = run_scan(monkeypatch, scanner)

    assert len(children) == started
    for child in children:
        lost = sorted(
            name
            for name, value in parent.items()
            if name != "PATH"
            and not name.startswith(REWRITTEN)
            and child.env.get(name) != value
        )
        assert lost == []
        assert child.env.get("HOME") == operator_home.as_posix()
        assert [name for name in FETCH_ONLY if name in child.env] == []
        assert git_block(child.env) == [*git_block(OVERRIDDEN), *GIT_SAFETY_ENTRIES]


def test_the_scan_leaves_the_operators_own_environment_as_it_was(monkeypatch, tmp_path):
    plant(monkeypatch, ABSENT, KEPT)
    before = snapshot_environ()

    scan_with_fetch(monkeypatch, tmp_path)

    assert differing_names(snapshot_environ(), before) == []
