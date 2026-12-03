# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The environment of a child that downloads sources from addresses a scan names.

trivy's Terraform checks download the source of every ``module`` block a ``.tf`` file
names, from the address the scanned repository chose, with go-getter's default
getters: git (through the host's ``git``), mercurial, http and https, s3, gcs and
file. The git getter reads git's configuration and starts its credential helpers,
askpass program and ssh with their agent and keys; the http getter reads a netrc file
and the registry getter a ``TF_TOKEN_<host>`` variable; the s3 getter takes
credentials from the environment, ``~/.aws`` and the instance metadata service; the
gcs getter from the environment and ``~/.config/gcloud``.

A child of that kind starts with what it needs to run and to reach the network, and
with nothing that names a credential or a place one is kept:

- :func:`credential_free_environment` keeps the names on an allowlist of the
  caller's environment (``PATH``, the locale, the temporary directories, the CA
  bundles, the proxy settings, and trivy's own ``TRIVY_`` settings) and drops the
  rest. A name that carries one of the sandbox policy's credential markers is
  dropped even when the allowlist names it, and so is a value with a user name and
  a password in front of its host. ``HOME``, ``USERPROFILE``, ``APPDATA`` and
  ``LOCALAPPDATA`` are a directory the caller made new and empty, so no file of the
  operator's home or Windows profile is read.
- :func:`module_fetch_settings` are the settings the child needs besides: git
  reads no system or global configuration, runs no credential helper or askpass
  program, does not prompt and starts ssh with no agent, key or configuration
  (``git_command.git_unattended_environment``), and the AWS SDK does not ask the
  instance metadata service for credentials.

A module that needs credentials is therefore not fetched: trivy logs that it failed
to load and goes on without it.

Limit: an environment cannot hide a metadata server the host itself answers for the
gcs getter (the GCE metadata server answers any process on a host that has one), so
that getter can still be handed the host's own service account there.
"""

from __future__ import annotations

import os
import re
from typing import Dict, Mapping, Union

from automated_security_helper.utils.git_command import git_unattended_environment
from automated_security_helper.utils.sandbox.policy import (
    CA_BUNDLE_ENV_NAMES,
    CREDENTIAL_MARKERS,
    PROXY_ENV_NAMES,
)

#: The names kept whatever follows them: the search path, the locale and the time
#: zone, the temporary directories, and the Windows names a process needs to start.
_SYSTEM_NAMES = (
    "PATH",
    "LANG",
    "LANGUAGE",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
)

#: git's own spellings of the CA bundle settings, beside ``CA_BUNDLE_ENV_NAMES``.
_GIT_CA_BUNDLE_NAMES = ("GIT_SSL_CAINFO", "GIT_SSL_CAPATH")

#: Every name kept, and the prefixes a name may start with: ``LC_*`` locale settings
#: and the operator's trivy settings, which ASH itself reads.
KEPT_NAMES = frozenset(
    (*_SYSTEM_NAMES, *_GIT_CA_BUNDLE_NAMES, *CA_BUNDLE_ENV_NAMES, *PROXY_ENV_NAMES)
)
KEPT_PREFIXES = ("LC_", "TRIVY_")

#: A URL value with a user name, and perhaps a password, in front of its host.
_URL_USERINFO = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/@\s]*@")


def _carries_userinfo(name: str, value: str) -> bool:
    """Whether ``value`` has a user name or a password in front of a host.

    A proxy is also written without a scheme (``user:password@host:3128``), which
    the clients that read these variables accept, so its host part is read too.
    """
    if _URL_USERINFO.match(value):
        return True
    return name in PROXY_ENV_NAMES and "@" in value.partition("/")[0]


def _kept(name: str, value: str) -> bool:
    if name not in KEPT_NAMES and not name.startswith(KEPT_PREFIXES):
        return False
    if any(marker in name.upper() for marker in CREDENTIAL_MARKERS):
        return False
    return not _carries_userinfo(name, value)


def module_fetch_settings() -> Dict[str, str]:
    """The settings of a download that nobody supervises, without a home directory.

    git's, from ``git_command.git_unattended_environment``, and the switch that
    stops the AWS SDK asking the instance metadata service for credentials. A new
    dict on each call.
    """
    return {**git_unattended_environment(), "AWS_EC2_METADATA_DISABLED": "true"}


def credential_free_environment(
    source: Mapping[str, str], home: Union[str, os.PathLike[str]]
) -> Dict[str, str]:
    """A new environment: ``source`` through the allowlist, a home, the settings.

    A name of ``source`` that is on the allowlist (:data:`KEPT_NAMES` and
    :data:`KEPT_PREFIXES`) is kept with its value, unless the name carries a
    credential marker or the value a user name and password in front of a host. Every
    other name is left out. ``HOME``, ``USERPROFILE``, ``APPDATA`` and
    ``LOCALAPPDATA`` are ``home``, a directory the caller made for this child and
    nobody else uses, and the settings of :func:`module_fetch_settings` come last, so
    nothing in ``source`` replaces them. ``source`` is not changed.
    """
    environment = {name: value for name, value in source.items() if _kept(name, value)}
    home_directory = os.fspath(home)
    environment["HOME"] = home_directory
    environment["USERPROFILE"] = home_directory
    environment["APPDATA"] = home_directory
    environment["LOCALAPPDATA"] = home_directory
    environment.update(module_fetch_settings())
    return environment
