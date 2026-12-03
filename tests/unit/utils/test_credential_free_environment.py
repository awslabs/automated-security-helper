# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The environment of a child that downloads sources from addresses a scan names.

``credential_free_environment`` keeps the names on an allowlist of the caller's
environment, drops one that carries a credential marker or a value with a user name
and a password in front of its host, gives the child a home of its own, and ends with
the settings of ``module_fetch_settings``. Every other name is left out.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from automated_security_helper.utils.credential_free_env import (
    credential_free_environment,
    module_fetch_settings,
)
from automated_security_helper.utils.sandbox.policy import CREDENTIAL_MARKERS

pytestmark = pytest.mark.unit

HOME = "/run/a-new-empty-home"

#: Written apart and joined, so no value below reads as a credential in a URL.
USERINFO = "planted-user" + ":" + "planted-secret"

KEPT = [
    "PATH",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TRIVY_SKIP_DB_UPDATE",
    "TRIVY_MISCONFIG_SCANNERS",
]

LEFT_OUT = [
    "SSH_AUTH_SOCK",
    "SSH_ASKPASS",
    "GIT_ASKPASS",
    "GIT_SSH",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS",
    "NETRC",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "TF_TOKEN_registry_example_com",
    "TF_CLI_CONFIG_FILE",
    "AWS_PROFILE",
    "AWS_REGION",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CLOUDSDK_CONFIG",
    "AZURE_CLIENT_ID",
    "ASH_OFFLINE",
    "UV_CACHE_DIR",
    "PYTHONPATH",
    "USER",
]


def _built(source):
    return credential_free_environment(source, HOME)


@pytest.mark.parametrize("name", KEPT)
def test_a_name_on_the_allowlist_is_kept_with_its_value(name):
    built = _built({name: "a-value"})

    assert built.get(name) == "a-value"


@pytest.mark.parametrize("name", LEFT_OUT)
def test_a_name_off_the_allowlist_is_left_out(name):
    built = _built({name: "a-value"})

    assert name not in built


@pytest.mark.parametrize("marker", CREDENTIAL_MARKERS)
def test_a_name_with_a_credential_marker_is_left_out_under_an_allowed_prefix(marker):
    name = f"TRIVY_PLANTED_{marker}_VALUE"

    assert name not in _built({name: "a-value"})


@pytest.mark.parametrize(
    "value",
    [
        f"https://{USERINFO}@registry.invalid/path",
        "https://planted-user@registry.invalid/path",
        f"ssh://{USERINFO}@host.invalid/repo",
    ],
    ids=["user-and-password", "user-only", "other-scheme"],
)
def test_a_value_with_a_user_name_in_front_of_its_host_is_left_out(value):
    assert "TRIVY_PLANTED_REGISTRY" not in _built({"TRIVY_PLANTED_REGISTRY": value})


def test_a_url_with_an_at_sign_after_its_host_is_kept():
    value = "https://registry.invalid/path@2"

    assert _built({"TRIVY_REGISTRY": value})["TRIVY_REGISTRY"] == value


@pytest.mark.parametrize("name", ["HTTP_PROXY", "https_proxy", "ALL_PROXY"])
def test_a_proxy_written_without_a_scheme_is_read_for_a_password_too(name):
    assert name not in _built({name: f"{USERINFO}@proxy.invalid:3128"})
    assert _built({name: "proxy.invalid:3128"})[name] == "proxy.invalid:3128"


@pytest.mark.parametrize("path", [HOME, Path(HOME)], ids=["str", "path"])
def test_home_and_userprofile_name_the_directory_given(path):
    operators = {"HOME": "/home-of-the-operator", "USERPROFILE": "C:\\operator"}

    built = credential_free_environment(operators, path)

    assert built["HOME"] == os.fspath(path)
    assert built["USERPROFILE"] == os.fspath(path)


@pytest.mark.parametrize("path", [HOME, Path(HOME)], ids=["str", "path"])
def test_appdata_and_localappdata_name_the_directory_given(path):
    operators = {
        "APPDATA": "C:\\operator\\AppData\\Roaming",
        "LOCALAPPDATA": "C:\\operator\\AppData\\Local",
    }

    built = credential_free_environment(operators, path)

    assert built.get("APPDATA") == os.fspath(path)
    assert built.get("LOCALAPPDATA") == os.fspath(path)


def test_the_settings_come_last_and_replace_the_callers_own():
    source = {
        "GIT_TERMINAL_PROMPT": "1",
        "GIT_SSH_COMMAND": "ssh -i /opt/planted/key",
        "AWS_EC2_METADATA_DISABLED": "false",
    }

    built = _built(source)

    settings = module_fetch_settings()
    assert [name for name, value in settings.items() if built.get(name) != value] == []


def test_the_settings_name_no_home_and_turn_off_the_metadata_lookup():
    settings = module_fetch_settings()

    assert "HOME" not in settings
    assert "USERPROFILE" not in settings
    assert settings["AWS_EC2_METADATA_DISABLED"] == "true"
    assert settings["GIT_TERMINAL_PROMPT"] == "0"


def test_the_callers_mapping_is_not_changed():
    source = {"PATH": "/usr/bin", "SSH_AUTH_SOCK": "/run/agent.sock"}

    _built(source)

    assert source == {"PATH": "/usr/bin", "SSH_AUTH_SOCK": "/run/agent.sock"}


def test_nothing_is_read_from_the_process_environment(monkeypatch):
    monkeypatch.setenv("SSH_AUTH_SOCK", "/run/agent.sock")

    assert "SSH_AUTH_SOCK" not in _built({})
