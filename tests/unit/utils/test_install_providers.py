# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Install providers build commands; they run nothing and substitute nothing.

Covers the recognizer (a declared command parsed by exact shape), each provider's
mapping and refusal text, the selection rules of ``--providers`` (permission
boundary plus preference order, a refusal naming every provider tried), the
virtualenv helpers (file reads only) and the ``--binary-path`` validator (hashes the
file, never runs it).
"""

from __future__ import annotations

import errno
import os
import sys
from pathlib import Path

import pytest

from automated_security_helper.utils import install_providers as ip
from automated_security_helper.utils.download_utils import (
    _PINNED_TOOL_INSTALL_SCRIPT,
    create_pinned_tool_install_command,
    create_url_download_command,
    pinned_command_without_system_tools,
    refusing_install_command,
)
from automated_security_helper.utils.rules_bundles import (
    create_rules_bundle_install_command,
)
from tests.utils.stand_ins import write_stand_in

pytestmark = pytest.mark.unit


def _marker_program(directory: Path, name: str, marker: Path) -> Path:
    """A program named ``name`` that creates ``marker`` if it is ever started.

    In the form the host starts (``tests/utils/stand_ins.py``): the script on POSIX,
    a ``<name>.bat`` launcher for it on Windows, where a shebang script is no
    program. The path returned is the file a start names, the one a test forces.
    """
    source = f"open({str(marker)!r}, 'w').close()\n"
    return write_stand_in(directory, name, source).files[-1]


DEFAULT = ip.RouteContext(platform_name="linux", arch="amd64", bin_dir=Path("/x/bin"))
EXPLICIT = ip.RouteContext(
    platform_name="linux", arch="amd64", bin_dir=Path("/x/bin"), explicit=True
)
ROOT = ip.RouteContext(
    platform_name="linux", arch="amd64", bin_dir=None, is_root=True, explicit=True
)
UV_TOOL = [
    "uv",
    "tool",
    "install",
    "--python",
    ">=3.10,<3.14",
    "--with",
    "dep>=1",
    "checkov>=3,<4",
]


def _tool(argv=None, tool="checkov"):
    return ip.classify_install_command(argv or UV_TOOL, False, tool)


def _argvs(route):
    return [list(command) for command in route.commands]


def test_recognizer_parses_python_request_and_with_dependencies_from_the_argv():
    request = _tool()

    assert request.kind == ip.CommandKind.PYTHON_TOOL
    assert request.spec == "checkov>=3,<4"
    assert request.runtime_request == ">=3.10,<3.14"
    assert request.with_dependencies == ("dep>=1",)


def test_recognizer_keeps_a_uv_shape_it_does_not_understand_opaque():
    request = _tool(["uv", "tool", "install", "--editable", "x", "y"])

    assert request.kind == ip.CommandKind.OPAQUE
    assert request.native_provider == "uv"


def test_recognizer_passes_apt_npm_gem_shell_and_pinned_commands_to_their_owners():
    pinned = list(
        create_pinned_tool_install_command("grype", "linux", "amd64", "/b").args
    )
    owners = {
        "apt": ip.classify_install_command(["apt-get", "install", "-y", "jq"]),
        "npm": ip.classify_install_command(["npm", "install", "-g", "x"]),
        "gem": ip.classify_install_command(["gem", "install", "cfn-nag"]),
        "custom": ip.classify_install_command(["echo $HOME"], True),
        "release-download": ip.classify_install_command(pinned, False, "grype"),
        "pip": ip.classify_install_command(
            [sys.executable, "-m", "pip", "install", "a"]
        ),
    }

    for owner, request in owners.items():
        assert request.native_provider == owner, (owner, request)
    assert owners["release-download"].tool == "grype"


@pytest.mark.parametrize(
    "argv",
    [
        ["apk", "add", "x"],
        ["apk", "--no-cache", "--no-interactive", "add", "x"],
        ["/sbin/apk", "add", "x"],
    ],
)
def test_recognizer_passes_an_apk_command_to_the_apk_provider(argv):
    request = ip.classify_install_command(argv)

    assert request.kind == ip.CommandKind.NATIVE_PACKAGE
    assert request.native_provider == "apk"


@pytest.mark.parametrize(
    "argv",
    [
        UV_TOOL,
        ["apt-get", "install", "-y", "jq=1.7"],
        ["gem", "install", "cfn-nag"],
        ["npm", "install", "-g", "x@1"],
        [sys.executable, "-m", "pip", "install", "ash[sarif]"],
    ],
)
def test_the_default_route_rebuilds_the_declared_argv_byte_for_byte(argv):
    request = ip.classify_install_command(argv, False, "checkov")

    route = ip.route_install(request, ip.EnvOptions(), providers=None, context=DEFAULT)

    assert isinstance(route, ip.Route), route
    assert _argvs(route) == [argv]
    assert route.provider == request.native_provider
    assert route.skipped == ()


@pytest.mark.parametrize(
    "argv",
    [
        ["apk", "add", "jq"],
        ["apk", "--no-cache", "--no-interactive", "add", "jq"],
        ["apk", "add", "--no-cache", "jq=1.7.1-r0"],
    ],
)
def test_the_default_route_of_an_apk_add_is_the_declared_argv_owned_by_apk(argv):
    request = ip.classify_install_command(argv, False, "jq-like")

    route = ip.route_install(request, ip.EnvOptions(), providers=None, context=DEFAULT)

    assert isinstance(route, ip.Route), route
    assert _argvs(route) == [argv]
    assert route.provider == "apk"
    assert route.skipped == ()


def test_pipx_maps_with_dependencies_to_inject_commands():
    request = ip.classify_install_command(
        ["uv", "tool", "install", "--python", "3.12", "--with", "dep>=1", "bandit>=1"],
        False,
        "bandit",
    )

    route = ip.route_install(
        request, ip.EnvOptions(), providers=["pipx"], context=EXPLICIT
    )

    assert _argvs(route) == [
        ["pipx", "install", "--python", "3.12", "bandit>=1"],
        ["pipx", "inject", "bandit", "dep>=1"],
    ]


def test_pipx_refuses_a_specifier_runtime_request_naming_the_capability():
    refused = ip.route_install(
        _tool(), ip.EnvOptions(), providers=["pipx"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused)
    expected_reason = (
        "pipx does not support interpreter requests (an interpreter request "
        "given as a version range ('>=3.10,<3.14'); pipx --python takes an "
        "executable, a version or a path)"
    )
    assert refused.tried == (("pipx", expected_reason),)
    assert refused.text.endswith(
        "Nothing was installed for checkov; no provider outside the list was tried "
        "and none was substituted."
    )


def test_a_refusal_never_falls_back_to_another_provider():
    refused = ip.route_install(
        _tool(), ip.EnvOptions(), providers=["pipx", "cargo"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused)
    assert [name for name, _ in refused.tried] == ["pipx", "cargo"]
    assert "uv" not in [name for name, _ in refused.tried]


def test_the_first_listed_capable_provider_wins_and_earlier_skips_are_kept():
    route = ip.route_install(
        _tool(), ip.EnvOptions(), providers=["pipx", "uv"], context=EXPLICIT
    )

    assert route.provider == "uv"
    assert [name for name, _ in route.skipped] == ["pipx"]
    assert _argvs(route) == [UV_TOOL]


def test_a_system_package_manager_builds_from_the_facet_row_with_its_caveat():
    route = ip.route_install(
        _tool(), ip.EnvOptions(), providers=["brew"], context=EXPLICIT
    )

    assert _argvs(route) == [["brew", "install", "checkov"]]
    assert route.caveats and "not the plugin's declared range" in route.caveats[0]


def _with_an_apt_row(monkeypatch):
    """A facet that names an apt package, which no shipped row does yet."""
    from automated_security_helper.base.install_package_facets import (
        EcosystemPackage,
        InstallPackageFacet,
    )

    facet = InstallPackageFacet(
        tool="jq-like",
        rows=(EcosystemPackage("apt", "jq", "distro packages lag"),),
        preference=("apt",),
    )
    monkeypatch.setattr(ip, "install_package_facet", lambda tool: facet)


def test_a_privileged_manager_refuses_when_the_run_is_not_root_and_adds_no_sudo(
    monkeypatch,
):
    _with_an_apt_row(monkeypatch)
    request = ip.classify_install_command(["gem", "install", "x"], False, "jq-like")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["apt"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused)
    assert "apt does not support unprivileged installs" in refused.text
    assert "ASH does not add sudo" in refused.text


def test_a_privileged_manager_with_a_row_builds_when_root(monkeypatch):
    _with_an_apt_row(monkeypatch)
    root = ip.RouteContext(
        platform_name="linux", arch="amd64", bin_dir=None, is_root=True, explicit=True
    )
    request = ip.classify_install_command(["gem", "install", "x"], False, "jq-like")

    route = ip.route_install(request, ip.EnvOptions(), providers=["apt"], context=root)

    assert _argvs(route) == [["apt-get", "install", "-y", "jq"]]
    assert route.caveats == ("distro packages lag",)


def test_a_manager_with_no_row_for_the_tool_is_refused_naming_the_missing_row():
    request = ip.classify_install_command(
        ["gem", "install", "x"], False, "unknown-tool"
    )

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["apt"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused)
    assert "facet has no apt row for unknown-tool" in refused.text


def _with_a_row(monkeypatch, ecosystem, package, caveat, tool="jq-like"):
    """A facet that names one ``ecosystem`` package for ``tool``."""
    from automated_security_helper.base.install_package_facets import (
        EcosystemPackage,
        InstallPackageFacet,
    )

    facet = InstallPackageFacet(
        tool=tool,
        rows=(EcosystemPackage(ecosystem, package, caveat),),
        preference=(ecosystem,),
    )
    monkeypatch.setattr(ip, "install_package_facet", lambda _name: facet)


def test_apk_is_a_privileged_system_manager_registered_right_after_zypper():
    apk = ip.INSTALL_PROVIDERS["apk"]

    assert isinstance(apk, ip.PackageManagerProvider)
    assert apk.install_prefix == ("apk", "--no-cache", "--no-interactive", "add")
    assert apk.privileged is True
    assert apk.description == "Alpine packages"
    assert ip.KNOWN_PROVIDERS.index("apk") == ip.KNOWN_PROVIDERS.index("zypper") + 1
    assert ip.parse_providers("apk, APT") == (["apk", "apt"], None)


def test_yum_is_described_as_the_yum_front_end_of_the_red_hat_family():
    yum = ip.INSTALL_PROVIDERS["yum"]

    assert yum.description == "the yum front end of the Red Hat family"


def test_a_root_apk_build_puts_the_non_interactive_options_before_the_add_verb(
    monkeypatch,
):
    _with_a_row(monkeypatch, "apk", "jq", "Alpine packages lag upstream")
    request = ip.classify_install_command(["gem", "install", "x"], False, "jq-like")

    route = ip.route_install(request, ip.EnvOptions(), providers=["apk"], context=ROOT)

    assert isinstance(route, ip.Route), route
    assert route.provider == "apk"
    assert _argvs(route) == [["apk", "--no-cache", "--no-interactive", "add", "jq"]]
    assert route.caveats == ("Alpine packages lag upstream",)
    assert route.skipped == ()


def test_apk_refuses_when_the_run_is_not_root_and_adds_no_sudo(monkeypatch):
    _with_a_row(monkeypatch, "apk", "jq", "Alpine packages lag upstream")
    request = ip.classify_install_command(["gem", "install", "x"], False, "jq-like")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["apk"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused)
    assert [name for name, _ in refused.tried] == ["apk"]
    assert (
        "apk installs system packages as root and this run is not root; "
        "ASH does not add sudo"
    ) in refused.text


def test_apk_with_no_row_for_the_tool_is_refused_naming_the_missing_row():
    request = ip.classify_install_command(
        ["gem", "install", "x"], False, "unknown-tool"
    )

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["apk"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused)
    assert "facet has no apk row for unknown-tool" in refused.text
    # The missing row is refused before the run's privileges are looked at.
    assert "not root" not in refused.text


@pytest.mark.parametrize(
    "manager, prefix",
    [
        ("apt", ["apt-get", "install", "-y"]),
        ("apk", ["apk", "--no-cache", "--no-interactive", "add"]),
    ],
)
def test_a_uv_tool_routed_to_a_privileged_manager_drops_the_range_and_says_so(
    monkeypatch, manager, prefix
):
    _with_a_row(
        monkeypatch,
        manager,
        "checkov-pkg",
        "installs the version the distribution carries, not the plugin's range",
        tool="checkov",
    )

    route = ip.route_install(
        _tool(), ip.EnvOptions(), providers=[manager], context=ROOT
    )

    assert isinstance(route, ip.Route), route
    assert _argvs(route) == [[*prefix, "checkov-pkg"]]
    assert route.caveats == (
        "installs the version the distribution carries, not the plugin's range",
        (
            f"{manager} installs checkov as a system package and does not honor the "
            "interpreter request ('>=3.10,<3.14') or the --with dependencies "
            "(dep>=1) from the declared install"
        ),
    )


def test_apk_is_tried_by_default_only_for_a_command_declared_for_it():
    facet = ip.install_package_facet("checkov")

    assert "apk" not in ip.candidate_order(None, "uv", facet)
    assert ip.candidate_order(None, "apk", facet)[0] == "apk"


def test_the_nix_provider_refuses_an_exact_pin_and_an_interpreter_request(monkeypatch):
    exact = ip.classify_install_command(
        ["uv", "tool", "install", "checkov==3.2.1"], False, "checkov"
    )
    ranged = _tool()

    refused_pin = ip.route_install(
        exact, ip.EnvOptions(), providers=["nix"], context=EXPLICIT
    )
    refused_runtime = ip.route_install(
        ranged, ip.EnvOptions(), providers=["nix"], context=EXPLICIT
    )

    assert (
        "nix does not support binary pinning (an exact version pin" in refused_pin.text
    )
    assert "nix does not support interpreter requests" in refused_runtime.text


def test_the_nix_provider_realizes_the_flake_once_per_run(monkeypatch):
    from automated_security_helper.utils import subprocess_utils

    monkeypatch.setattr(
        subprocess_utils,
        "find_executable",
        lambda c: "/nix/bin/nix" if c == "nix" else None,
    )
    monkeypatch.setenv("ASH_NIX_FLAKE_REF", "github:example/flake")
    plain = ip.classify_install_command(
        ["uv", "tool", "install", "bandit"], False, "bandit"
    )

    route = ip.route_install(
        plain, ip.EnvOptions(), providers=["nix"], context=EXPLICIT
    )

    assert _argvs(route) == [
        [
            "/nix/bin/nix",
            "--extra-experimental-features",
            "nix-command flakes",
            "develop",
            "github:example/flake",
            "--command",
            "python3",
            "-c",
            "pass",
        ]
    ]
    assert route.run_once_key == "nix:github:example/flake"


def test_the_release_download_provider_serves_a_downloadable_tool_from_a_uv_declaration():
    request = ip.classify_install_command(
        ["uv", "tool", "install", "opengrep"], False, "opengrep"
    )

    route = ip.route_install(
        request, ip.EnvOptions(), providers=["release-download"], context=EXPLICIT
    )

    assert isinstance(route, ip.Route), route
    assert route.commands[0][0] == sys.executable
    assert route.commands[0][1] == "-c"
    assert route.commands[0][3] == "opengrep"


#: cfn-guard's rules-bundle install, as ``rules_bundles`` builds it.
_RULES_BUNDLE_ARGV = list(
    create_rules_bundle_install_command("aws-guard-rules-registry").args
)


def test_the_rules_bundle_install_is_recognized_as_a_release_download():
    """cfn-guard's rules-bundle install is a pinned release download of its own.

    Recognized by its exact script, it belongs to release-download, which runs it
    as declared, the way it runs the pinned binary download beside it.
    """
    request = ip.classify_install_command(_RULES_BUNDLE_ARGV, False, "cfn-guard")

    assert request.kind == ip.CommandKind.RELEASE_DOWNLOAD, request
    assert request.native_provider == "release-download", request
    assert request.tool == "cfn-guard", request


@pytest.mark.parametrize(
    "argv, shell",
    [
        (_RULES_BUNDLE_ARGV, True),
        ([*_RULES_BUNDLE_ARGV, "more"], False),
        (["/not/the/interpreter", *_RULES_BUNDLE_ARGV[1:]], False),
        ([_RULES_BUNDLE_ARGV[0], "-u", *_RULES_BUNDLE_ARGV[2:]], False),
        (
            [
                *_RULES_BUNDLE_ARGV[:2],
                _RULES_BUNDLE_ARGV[2] + "; print()",
                _RULES_BUNDLE_ARGV[3],
            ],
            False,
        ),
    ],
    ids=[
        "shell",
        "extra-argument",
        "other-interpreter",
        "other-flag",
        "longer-script",
    ],
)
def test_a_command_that_only_resembles_the_rules_bundle_install_stays_custom(
    argv, shell
):
    """Recognition checks every part of the command's shape.

    The shell flag, length, interpreter, flag and script must all match.
    """
    request = ip.classify_install_command(argv, shell, "cfn-guard")

    assert request.kind == ip.CommandKind.CUSTOM, request


@pytest.mark.parametrize(
    "argv, shell",
    [
        (list(refusing_install_command("why").args), True),
        ([*refusing_install_command("why").args, "more"], False),
        (["/not/the/interpreter", *refusing_install_command("why").args[1:]], False),
        ([sys.executable, "-u", *refusing_install_command("why").args[2:]], False),
        (
            [
                sys.executable,
                "-c",
                "import sys; sys.exit(sys.argv[1]); print()",
                "why",
            ],
            False,
        ),
    ],
    ids=[
        "shell",
        "extra-argument",
        "other-interpreter",
        "other-flag",
        "longer-script",
    ],
)
def test_release_download_refuses_a_command_that_only_resembles_the_refusal(
    argv, shell
):
    """Only the exact refusal runs as declared under release-download.

    The command a plugin declares when it cannot install its tool installs
    nothing, so release-download runs it as declared. A custom command that
    differs from it in its shell flag, length, interpreter, flag or script is the
    plugin's own, which only custom runs: release-download refuses it, naming custom.
    """
    request = ip.classify_install_command(argv, shell, "grype")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["release-download"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused), refused
    assert refused.tried == (
        (
            "release-download",
            (
                "release-download does not support custom install commands (the "
                "declared command is the plugin's own, not a pinned release download; "
                "list custom to run it as declared)"
            ),
        ),
    )


def _with_nix_on_path(monkeypatch):
    """nix resolves, and the flake it would realize is a fixed one.

    The nix provider looks nix up and reads the flake reference when it builds a
    command, so a route to nix is built the same whatever this host has installed.
    A provider builds argv lists and starts nothing.
    """
    from automated_security_helper.utils import subprocess_utils

    monkeypatch.setattr(
        subprocess_utils,
        "find_executable",
        lambda c: "/nix/bin/nix" if c == "nix" else None,
    )
    monkeypatch.setenv("ASH_NIX_FLAKE_REF", "github:example/flake")


#: What release-download says of a command that is a plugin's own.
_CUSTOM_REFUSED_BY_RELEASE_DOWNLOAD = (
    "release-download does not support custom install commands (the declared "
    "command is the plugin's own, not a pinned release download; list custom to "
    "run it as declared)"
)

#: The two providers that run a command as declared: ``custom`` a plugin's own
#: command and ``release-download`` the pinned downloads ASH builds. Every other
#: provider only rebuilds a command from the name of its tool, except that ``uv`` also
#: runs a ``uv`` command ASH does not parse as declared (``_UNPARSED_UV_ARGV``).
_OWNERS = ("custom", "release-download")
_REBUILDERS = [name for name in ip.KNOWN_PROVIDERS if name not in _OWNERS]
_NOT_CUSTOM = [name for name in ip.KNOWN_PROVIDERS if name != "custom"]
_NOT_RELEASE_DOWNLOAD = [
    name for name in ip.KNOWN_PROVIDERS if name != "release-download"
]
_EVERY_PROVIDER = list(ip.KNOWN_PROVIDERS)


@pytest.mark.parametrize("provider", _REBUILDERS)
def test_the_refusing_command_runs_as_declared_whichever_provider_is_listed(
    monkeypatch, provider
):
    """The command that only refuses is never rebuilt from the name of its tool.

    A plugin that cannot install its tool declares a command that writes why and exits
    1. Listed first, a package manager or nix rebuilt it from the tool's facet row as
    an install of the tool: the run read as installed and exited 0, and the reason the
    plugin gave was never shown. The route is the first listed provider and the
    command as declared, made before any builder runs, and it is not the one
    realization nix does for a run.
    """
    _with_nix_on_path(monkeypatch)
    declared = list(refusing_install_command("why").args)
    request = ip.classify_install_command(declared, False, "grype")

    route = ip.route_install(
        request, ip.EnvOptions(), providers=[provider], context=EXPLICIT
    )

    assert isinstance(route, ip.Route), route
    assert route.provider == provider, route
    assert _argvs(route) == [declared], _argvs(route)
    assert route.run_once_key is None, route


@pytest.mark.parametrize("provider", _OWNERS)
def test_custom_and_release_download_run_the_refusal_as_declared(provider):
    """Custom and release-download run the refusal as declared, each as itself."""
    declared = list(refusing_install_command("why").args)
    request = ip.classify_install_command(declared, False, "grype")

    route = ip.route_install(
        request, ip.EnvOptions(), providers=[provider], context=EXPLICIT
    )

    assert isinstance(route, ip.Route), route
    assert _argvs(route) == [declared], _argvs(route)


@pytest.mark.parametrize("provider", _NOT_CUSTOM)
def test_no_provider_but_custom_serves_a_plugins_own_command(monkeypatch, provider):
    """A plugin's own command runs only as declared, and only custom runs it.

    A command that is neither a package nor one of ASH's downloads is the plugin's
    own. Rebuilt from the name of its tool by another provider it was one more
    install of the tool, and the command it stood for never ran. Every provider but
    custom is skipped for it, without being asked to build it, and says to list
    custom.
    """
    _with_nix_on_path(monkeypatch)
    request = ip.classify_install_command(["./get-checkov.sh"], False, "checkov")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=[provider], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused), refused
    ((name, reason),) = refused.tried
    assert name == provider
    expected = f"{provider} does not support custom install commands ("
    assert reason.startswith(expected), reason
    assert reason.endswith("list custom to run it as declared)"), reason


def test_custom_runs_a_plugins_own_command_as_declared():
    """The one provider that serves a plugin's own command serves it unchanged."""
    declared = ["./get-checkov.sh"]
    request = ip.classify_install_command(declared, False, "checkov")

    route = ip.route_install(
        request, ip.EnvOptions(), providers=["custom"], context=EXPLICIT
    )

    assert isinstance(route, ip.Route), route
    assert route.provider == "custom"
    assert _argvs(route) == [declared], _argvs(route)


@pytest.mark.parametrize("provider", _NOT_RELEASE_DOWNLOAD)
def test_no_provider_but_release_download_serves_a_pinned_release_download(
    monkeypatch, provider
):
    """A pinned download ASH built runs only as declared, by release-download.

    It is not a package: a package manager or nix that carries the tool does not
    carry the download. Rebuilt from the name of its tool by another provider it was
    an install of something else under the same name. Every provider but
    release-download is skipped for it, without being asked to build it, and says to
    list release-download.
    """
    _with_nix_on_path(monkeypatch)
    pinned = list(
        create_pinned_tool_install_command("grype", "linux", "amd64", "/b").args
    )
    request = ip.classify_install_command(pinned, False, "grype")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=[provider], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused), refused
    ((name, reason),) = refused.tried
    assert name == provider
    assert "list release-download" in reason, reason


def test_nix_does_not_rebuild_the_rules_bundle(monkeypatch):
    """cfn-guard's rules bundle is not the tool, and nix does not carry it.

    Under custom and nix the bundle was refused by custom and then rebuilt by nix into
    the same ``nix develop`` its tool's binary maps to, counted once for the run: the
    bundle was never installed and the run exited 0. It is refused, and the reason
    from nix names the provider that runs it.
    """
    _with_nix_on_path(monkeypatch)
    request = ip.classify_install_command(_RULES_BUNDLE_ARGV, False, "cfn-guard")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["custom", "nix"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused), refused
    assert [name for name, _ in refused.tried] == ["custom", "nix"]
    reasons = dict(refused.tried)
    assert "list release-download" in reasons["nix"], reasons


def _pinned_download(tool):
    """ASH's pinned download of ``tool``'s binary for linux/amd64, as an argv."""
    return list(create_pinned_tool_install_command(tool, "linux", "amd64", "/b").args)


#: opengrep's pinned download, and the download retold for
#: ``--no-inherit-system-tools``: the two commands its scanner can declare for it.
#: opengrep has a nix row, and the flake pins the same release assets, but nix installs
#: into the Nix store, which this install's own lookup never reads.
_OPENGREP_PINNED_ARGV = _pinned_download("opengrep")
_OPENGREP_PINNED_DOWNLOADS = [
    _OPENGREP_PINNED_ARGV,
    pinned_command_without_system_tools(_OPENGREP_PINNED_ARGV),
]
_OPENGREP_PINNED_IDS = ["pinned", "pinned-without-system-tools"]


@pytest.mark.parametrize("argv", _OPENGREP_PINNED_DOWNLOADS, ids=_OPENGREP_PINNED_IDS)
def test_nix_refuses_a_pinned_download_and_names_mode_nix(monkeypatch, argv):
    """nix does not serve a pinned download, and says what to run instead.

    opengrep has a nix row and the flake pins the release assets of ASH's download, but
    nix puts the tool in the Nix store, which the install's own lookup never reads, so
    the run would end with opengrep still absent. The flake reference can also be
    overridden, so what nix builds is not something the route can show. The reason nix
    gives names ``--mode nix``, which scans with the flake's build, and
    ``list release-download``, which installs ASH's own copy. The download retold for
    ``--no-inherit-system-tools`` is refused alike.
    """
    _with_nix_on_path(monkeypatch)
    request = ip.classify_install_command(argv, False, "opengrep")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["nix"], context=EXPLICIT
    )

    assert request.kind == ip.CommandKind.RELEASE_DOWNLOAD, request
    assert request.tool == "opengrep", request
    assert isinstance(refused, ip.Refused), refused
    ((name, reason),) = refused.tried
    assert name == "nix"
    assert "--mode nix" in reason, reason
    assert "Nix store" in reason, reason
    assert "list release-download" in reason, reason


@pytest.mark.parametrize("argv", _OPENGREP_PINNED_DOWNLOADS, ids=_OPENGREP_PINNED_IDS)
def test_nix_then_release_download_gives_opengreps_pinned_download_to_release_download(
    monkeypatch, argv
):
    """release-download serves the download when it is listed after nix.

    nix is skipped with its reason, and release-download runs the command as declared,
    so ``--providers nix,release-download`` installs ASH's own copy of opengrep. Were
    the download nix's, the pair would stop at nix and leave opengrep in the Nix store
    only.
    """
    _with_nix_on_path(monkeypatch)
    request = ip.classify_install_command(argv, False, "opengrep")

    route = ip.route_install(
        request,
        ip.EnvOptions(),
        providers=["nix", "release-download"],
        context=EXPLICIT,
    )

    assert isinstance(route, ip.Route), route
    assert route.provider == "release-download", route
    assert route.commands == (tuple(argv),), route
    assert route.run_once_key is None, route
    assert [name for name, _ in route.skipped] == ["nix"], route
    assert "--mode nix" in dict(route.skipped)["nix"], route


@pytest.mark.parametrize(
    "argv",
    [_pinned_download("cfn-guard"), _RULES_BUNDLE_ARGV],
    ids=["the-pinned-binary", "the-rules-bundle"],
)
def test_control_nix_still_refuses_cfn_guards_binary_and_rules_bundle(
    monkeypatch, argv
):
    """cfn-guard's two downloads stay release-download's: a control.

    cfn-guard has a nix row, and the flake carries the tool, but nix installs into the
    Nix store, and the rules bundle is no tool's binary at all. Rebuilt by nix, either
    was the ``nix develop`` of the whole toolchain, counted as the download the command
    stood for.
    """
    _with_nix_on_path(monkeypatch)
    request = ip.classify_install_command(argv, False, "cfn-guard")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["nix"], context=EXPLICIT
    )

    assert request.kind == ip.CommandKind.RELEASE_DOWNLOAD, request
    assert isinstance(refused, ip.Refused), refused
    ((name, reason),) = refused.tried
    assert name == "nix"
    assert "list release-download" in reason, reason


@pytest.mark.parametrize("tool", ["grype", "gitleaks"])
def test_control_nix_refuses_the_pinned_download_of_other_tools_with_a_nix_row(
    monkeypatch, tool
):
    """nix refuses the pinned download of any tool it has a row for, opengrep or not.

    grype and gitleaks have nix rows, so the flake carries the tools, but their pinned
    downloads are release-download's, like opengrep's: nix installs into the Nix store,
    where this install does not look.
    """
    _with_nix_on_path(monkeypatch)
    request = ip.classify_install_command(_pinned_download(tool), False, tool)

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["nix"], context=EXPLICIT
    )

    assert request.kind == ip.CommandKind.RELEASE_DOWNLOAD, request
    assert isinstance(refused, ip.Refused), refused
    ((name, reason),) = refused.tried
    assert name == "nix"
    assert "list release-download" in reason, reason


def test_control_nix_refuses_opengreps_url_download(monkeypatch):
    """nix refuses opengrep's download at a configured version too: a control.

    opengrep at a configured version with a digest installs by a download of its own,
    from a URL: some other release than the one the flake pins. Rebuilt by nix it
    would be the ``nix develop`` of the pinned toolchain, and the configured version
    would never be installed.
    """
    _with_nix_on_path(monkeypatch)
    download = create_url_download_command(
        url="https://example.invalid/opengrep",
        destination="/b",
        rename_to="opengrep",
        expected_sha256="a" * 64,
    )
    request = ip.classify_install_command(list(download.args), False, "opengrep")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["nix"], context=EXPLICIT
    )

    assert request.kind == ip.CommandKind.RELEASE_DOWNLOAD, request
    assert isinstance(refused, ip.Refused), refused
    ((name, reason),) = refused.tried
    assert name == "nix"
    assert "list release-download" in reason, reason


#: A ``uv tool install`` the parser does not recognize, one with an option beyond
#: ``--python`` and ``--with``: the plugin's own uv command, kept as it declared it.
_UNPARSED_UV_ARGV = ["uv", "tool", "install", "--editable", "./checkov"]


#: Every provider but uv, the one that declared ``_UNPARSED_UV_ARGV``.
_NOT_UV = [name for name in ip.KNOWN_PROVIDERS if name != "uv"]


@pytest.mark.parametrize("provider", _NOT_UV)
def test_an_unparsed_uv_command_is_run_only_by_uv(monkeypatch, provider):
    """A ``uv`` command ASH does not parse runs as declared, by uv alone.

    ASH cannot say which package such a command installs, so no other provider's
    package of the tool is a stand-in for it: rebuilt from the name of its tool by a
    package manager or nix it was an install of something else, counted as the install
    the command stood for. uv runs it as declared, and every other provider says to
    list uv. The refusal names the capability the plugin's own commands are refused
    for, running a command as declared: the command is no Python tool install that
    the other provider lacks the means to make.
    """
    _with_nix_on_path(monkeypatch)
    request = ip.classify_install_command(_UNPARSED_UV_ARGV, False, "checkov")
    assert request.kind == ip.CommandKind.OPAQUE, request

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=[provider], context=EXPLICIT
    )
    served = ip.route_install(
        request, ip.EnvOptions(), providers=["uv"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused), refused
    ((name, reason),) = refused.tried
    assert name == provider
    assert "list uv" in reason, reason
    expected = f"{provider} does not support {ip.Capability.CUSTOM_COMMANDS.value} ("
    assert reason.startswith(expected), reason
    assert ip.Capability.PYTHON_TOOL_INSTALLS.value not in reason, reason
    assert isinstance(served, ip.Route), served
    assert served.provider == "uv", served
    assert served.commands == (tuple(_UNPARSED_UV_ARGV),), served


def test_an_unparsed_command_runs_only_under_the_provider_that_declared_it():
    """The provider that runs a command ASH does not parse is the one that declared it.

    The classifier leaves only a ``uv tool install`` unparsed, but the rule does not
    name uv: an unparsed command declared for pipx is run as declared by pipx, and
    every other provider, uv included, says to list pipx. The request is built here
    because the classifier makes no unparsed command for any provider but uv.
    """
    declared = ("pipx", "install", "--editable", "./checkov")
    request = ip.InstallRequest(
        ip.CommandKind.OPAQUE,
        declared,
        "pipx",
        tool="checkov",
    )

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["uv"], context=EXPLICIT
    )
    served = ip.route_install(
        request, ip.EnvOptions(), providers=["pipx"], context=EXPLICIT
    )

    assert isinstance(refused, ip.Refused), refused
    ((name, reason),) = refused.tried
    assert name == "uv"
    assert "list pipx" in reason, reason
    assert isinstance(served, ip.Route), served
    assert served.provider == "pipx", served
    assert served.commands == (declared,), served


#: Every provider with uv last, so a route to uv passes over all the others first.
_UV_LAST = [*_NOT_UV, "uv"]


@pytest.mark.parametrize(
    "argv, owners, providers",
    [
        (["./get-checkov.sh"], ("custom",), _EVERY_PROVIDER),
        (_RULES_BUNDLE_ARGV, ("release-download",), _EVERY_PROVIDER),
        (list(refusing_install_command("why").args), (), _EVERY_PROVIDER),
        (_UNPARSED_UV_ARGV, ("uv",), _UV_LAST),
    ],
    ids=[
        "a-plugins-own-command",
        "the-rules-bundle",
        "the-refusal",
        "an-unparsed-uv-command",
    ],
)
def test_route_install_asks_no_builder_for_a_command_it_may_not_serve(
    monkeypatch, argv, owners, providers
):
    """The rule is kept once, above the providers, and no builder carries a copy.

    Every builder but the owners' is made to fail when it is asked to build the
    command, and every provider is listed, so each one before the owner is passed
    over by the route and never reaches its builder. The unparsed uv command lists uv
    last, so every other provider is passed over before the route reaches uv's. The
    refusal has no owner: it is served before any builder runs.
    """
    _with_nix_on_path(monkeypatch)

    def not_asked(*_args, **_kwargs):
        raise AssertionError("a builder was asked for a command it may not serve")

    for name, provider in ip.INSTALL_PROVIDERS.items():
        if name not in owners:
            monkeypatch.setattr(provider, "build", not_asked)
    request = ip.classify_install_command(argv, False, "grype")

    route = ip.route_install(
        request, ip.EnvOptions(), providers=providers, context=EXPLICIT
    )

    assert isinstance(route, ip.Route), route
    assert route.provider == (owners[0] if owners else providers[0]), route


@pytest.mark.parametrize(
    "argv",
    [
        [
            sys.executable,
            "-c",
            _PINNED_TOOL_INSTALL_SCRIPT + "; print()",
            "x",
            "y",
            "z",
            "d",
        ],
        [
            sys.executable,
            "-c",
            "print('automated_security_helper.utils.download_utils import install_x')",
        ],
    ],
    ids=["a-longer-pinned-script", "the-marker-inside-a-string-literal"],
)
def test_a_script_that_only_contains_the_download_marker_stays_custom(argv):
    """A download is recognized by its whole script, not by a fragment of it.

    A ``-c`` script that merely contains the text the downloader's commands share is
    a plugin's own command: it was classed as a release download and run as declared
    by release-download, in the place of the check that decides which commands that
    provider runs.
    """
    request = ip.classify_install_command(argv, False, "grype")

    refused = ip.route_install(
        request, ip.EnvOptions(), providers=["release-download"], context=EXPLICIT
    )

    expected = (("release-download", _CUSTOM_REFUSED_BY_RELEASE_DOWNLOAD),)
    assert request.kind == ip.CommandKind.CUSTOM, request
    assert request.native_provider == "custom", request
    assert isinstance(refused, ip.Refused), refused
    assert refused.tried == expected, refused


def test_the_url_download_command_is_a_release_download(tmp_path):
    """The command an opengrep version with a digest installs by is ASH's own download.

    Recognized by its own script, it runs as declared under release-download, as it
    did before the match was exact.
    """
    download = create_url_download_command(
        url="https://example.invalid/opengrep",
        destination=str(tmp_path / "bin"),
        rename_to="opengrep",
        expected_sha256="a" * 64,
    )
    argv = list(download.args)

    request = ip.classify_install_command(argv, False, "opengrep")
    route = ip.route_install(
        request, ip.EnvOptions(), providers=["release-download"], context=EXPLICIT
    )

    assert request.kind == ip.CommandKind.RELEASE_DOWNLOAD, request
    assert request.native_provider == "release-download", request
    assert request.tool == "opengrep", request
    assert isinstance(route, ip.Route), route
    assert _argvs(route) == [argv], _argvs(route)


def test_the_pinned_download_scripts_are_release_downloads_of_their_tool():
    """Both pinned scripts, the one the no-inherit rewrite swaps in too, name the tool.

    The tool is the command's fourth element, whatever the tool key the plugin gave.
    """
    pinned = list(
        create_pinned_tool_install_command("grype", "linux", "amd64", "/b").args
    )
    rewritten = pinned_command_without_system_tools(pinned)
    assert rewritten != pinned, "the rewrite must change the script"

    for argv in (pinned, rewritten):
        request = ip.classify_install_command(argv, False, None)

        assert request.kind == ip.CommandKind.RELEASE_DOWNLOAD, request
        assert request.native_provider == "release-download", request
        assert request.tool == "grype", request


def test_the_refusal_is_its_own_kind():
    """The command that only refuses is recognized by its exact shape, as a kind.

    It is not a custom command: a plugin's own command is the custom provider's to
    run, and the refusal is nobody's to rebuild.
    """
    declared = list(refusing_install_command("why").args)

    request = ip.classify_install_command(declared, False, "grype")

    assert request.kind.value == "refusal", request
    assert request.native_provider == "custom", request
    assert request.tool == "grype", request
    assert request.argv == tuple(declared), request


@pytest.mark.parametrize(
    "argv, shell",
    [
        (list(refusing_install_command("why").args), True),
        ([*refusing_install_command("why").args, "more"], False),
        (["/not/the/interpreter", *refusing_install_command("why").args[1:]], False),
        ([sys.executable, "-u", *refusing_install_command("why").args[2:]], False),
        (
            [
                sys.executable,
                "-c",
                "import sys; sys.exit(sys.argv[1]); print()",
                "why",
            ],
            False,
        ),
    ],
    ids=[
        "shell",
        "extra-argument",
        "other-interpreter",
        "other-flag",
        "longer-script",
    ],
)
def test_a_command_that_only_resembles_the_refusal_stays_custom(argv, shell):
    """Recognition checks every part of the refusal's shape.

    The shell flag, length, interpreter, flag and script must all match.
    """
    request = ip.classify_install_command(argv, shell, "grype")

    assert request.kind == ip.CommandKind.CUSTOM, request


def test_the_pip_install_shape_is_a_named_helper_and_the_class_is_unchanged():
    """The comparison that classes a pip install into ASH's own interpreter has a name.

    The classifier held it inline, on a line a scan's suppression had to pin by
    number. It is a helper of its own, a comparison that downloads and runs nothing,
    so a suppression can name the definition.
    """
    helper = getattr(ip, "_is_own_interpreter_pip_install", None)
    assert helper is not None, "the pip shape is compared inline in the classifier"
    assert helper([sys.executable, "-m", "pip", "install", "a"]) is True
    assert helper((sys.executable, "-m", "pip", "install")) is True
    for other in (
        [sys.executable, "-m", "pip", "download", "a"],
        [sys.executable, "-m", "pipx", "install", "a"],
        ["/not/the/interpreter", "-m", "pip", "install", "a"],
        [sys.executable, "-c", "pip", "install", "a"],
        [sys.executable, "-m", "pip"],
        [],
    ):
        assert helper(other) is False, other

    request = ip.classify_install_command(
        [sys.executable, "-m", "pip", "install", "a"], False, None
    )

    assert request.kind == ip.CommandKind.PYTHON_ENV, request
    assert request.native_provider == "pip", request
    assert request.requirements == ("a",), request
    assert request.target_python == sys.executable, request


def test_pip_installs_into_the_named_venv_and_refuses_an_interpreter_request_without_one():
    venv_env = ip.EnvOptions(virtualenv_path=Path("/v"))
    plain = ip.route_install(
        _tool(), ip.EnvOptions(), providers=["pip"], context=EXPLICIT
    )
    into_venv = ip.route_install(_tool(), venv_env, providers=["pip"], context=EXPLICIT)

    assert isinstance(plain, ip.Refused)
    assert "pip does not support interpreter requests" in plain.text
    assert _argvs(into_venv) == [
        [
            str(ip.venv_python(Path("/v"))),
            "-m",
            "pip",
            "install",
            "checkov>=3,<4",
            "dep>=1",
        ]
    ]


def test_uv_routes_tool_installs_into_a_venv_and_keeps_env_installs_on_ash():
    venv_env = ip.EnvOptions(virtualenv_path=Path("/v"))
    env_install = ip.classify_install_command(
        [sys.executable, "-m", "pip", "install", "a"], False, None
    )

    tool = ip.route_install(_tool(), venv_env, providers=["uv"], context=EXPLICIT)
    env = ip.route_install(env_install, venv_env, providers=["uv"], context=EXPLICIT)

    python = str(ip.venv_python(Path("/v")))
    assert _argvs(tool) == [
        [
            "uv",
            "pip",
            "install",
            "--no-config",
            "--python",
            python,
            "checkov>=3,<4",
            "dep>=1",
        ]
    ]
    # A PYTHON_ENV install is "into the environment running ASH" (cdk-nag declares
    # aws-cdk-lib so ASH's own process can import it) and never follows the venv:
    # rerouted, the install read INSTALLED while the next scan read MISSING, and a
    # uv-vended venv has no pip at all for the pip form.
    assert _argvs(env) == [
        ["uv", "pip", "install", "--no-config", "--python", sys.executable, "a"]
    ]


def test_a_python_env_install_never_follows_the_venv():
    venv_env = ip.EnvOptions(virtualenv_path=Path("/v"))
    declared = [sys.executable, "-m", "pip", "install", "aws-cdk-lib>=2"]
    env_install = ip.classify_install_command(list(declared), False, None)

    native = ip.route_install(env_install, venv_env, providers=None, context=DEFAULT)
    pip_routed = ip.route_install(
        env_install, venv_env, providers=["pip"], context=EXPLICIT
    )

    assert _argvs(native) == [declared], _argvs(native)
    assert _argvs(pip_routed) == [declared], _argvs(pip_routed)
    assert str(ip.venv_python(Path("/v"))) not in repr(
        _argvs(native) + _argvs(pip_routed)
    )


def test_a_system_manager_route_names_what_it_drops_from_the_declared_install():
    route = ip.route_install(
        _tool(), ip.EnvOptions(), providers=["brew"], context=EXPLICIT
    )

    assert isinstance(route, ip.Route), route
    assert _argvs(route) == [["brew", "install", "checkov"]]
    dropped = [c for c in route.caveats if "does not honor" in c]
    assert dropped, route.caveats
    assert "interpreter request ('>=3.10,<3.14')" in dropped[0], dropped
    assert "dep>=1" in dropped[0], dropped


def test_a_stub_provider_refuses_as_not_implemented_and_still_runs_its_own_declaration():
    refused = ip.route_install(
        _tool(), ip.EnvOptions(), providers=["go"], context=EXPLICIT
    )
    own = ip.classify_install_command(["go", "install", "x@latest"], False, "x")
    route = ip.route_install(own, ip.EnvOptions(), providers=["go"], context=EXPLICIT)

    assert "go is not implemented" in refused.text
    assert _argvs(route) == [["go", "install", "x@latest"]]


def test_every_registered_provider_declares_what_it_is():
    assert set(ip.KNOWN_PROVIDERS) == set(ip.INSTALL_PROVIDERS)
    for name, provider in ip.INSTALL_PROVIDERS.items():
        assert provider.name == name
        assert provider.description, name
        if provider.implemented:
            assert provider.capabilities(), name
        else:
            assert provider.capabilities() == frozenset(), name


def test_parse_providers_accepts_a_list_and_names_the_known_set_on_error():
    assert ip.parse_providers("uv, Pipx,uv") == (["uv", "pipx"], None)
    assert ip.parse_providers(None) == (None, None)
    names, error = ip.parse_providers("uv,nope")
    assert names is None
    assert "Unknown provider(s) in --providers: nope" in error
    assert "Known providers: " + ", ".join(ip.KNOWN_PROVIDERS) in error
    assert ip.parse_providers("uv,,pipx")[0] is None
    assert ip.parse_providers("  ")[0] is None


@pytest.mark.parametrize(
    "request_text, version, expected",
    [
        (">=3.10,<3.14", "3.12.3", True),
        (">=3.10,<3.12", "3.12.3", False),
        ("3.12", "3.12.3", True),
        ("3.11", "3.12.3", False),
        ("cpython@3.12", "3.12.3", None),
    ],
)
def test_a_runtime_request_is_judged_against_a_version_string(
    request_text, version, expected
):
    assert ip.request_satisfied(request_text, version) is expected


def test_runtime_requests_join_without_dropping_one():
    assert ip.joined_runtime_request([">=3.10,<3.15", ">=3.10,<3.14", None]) == (
        ">=3.10,<3.15,>=3.10,<3.14",
        None,
    )
    assert ip.joined_runtime_request(["3.12", "3.12"]) == ("3.12", None)
    assert ip.joined_runtime_request([None]) == (None, None)
    assert ip.joined_runtime_request(["3.12", ">=3.10"])[1] is not None


def test_a_virtualenv_is_read_from_its_cfg_and_nothing_is_executed(tmp_path):
    venv = tmp_path / "v"
    venv.mkdir()
    assert not ip.is_virtualenv(venv)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\nversion_info = 3.12.4.final.0\n")
    assert ip.is_virtualenv(venv)
    assert ip.pyvenv_cfg_version(venv) == "3.12.4.final.0"
    (venv / "pyvenv.cfg").write_text("version = 3.11.9\n")
    assert ip.pyvenv_cfg_version(venv) == "3.11.9"
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    assert ip.pyvenv_cfg_version(venv) is None


@pytest.fixture
def executable(tmp_path):
    marker = tmp_path / "RAN"
    tool_dir = tmp_path / "tool-dir"
    tool_dir.mkdir()
    return _marker_program(tool_dir, "checkov", marker), marker


def test_a_forced_binary_is_hashed_never_executed(executable):
    import hashlib

    path, marker = executable

    result = ip.validate_forced_binary("checkov", str(path), Path("/no/such/tree"))

    assert isinstance(result, ip.ForcedBinary)
    assert result.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert not marker.exists()
    assert ip.forced_binary_still_usable(result)


def test_a_forced_binary_whose_content_changed_is_no_longer_usable(executable):
    """The recorded SHA-256 is re-checked where a decision rests on the force: a
    regular, executable file at the same path whose bytes changed is not the
    validated binary (and is still never executed)."""
    path, marker = executable
    result = ip.validate_forced_binary("checkov", str(path), Path("/no/such/tree"))
    assert ip.forced_binary_still_usable(result)

    path.write_text("#!/bin/sh\necho other\n")
    path.chmod(0o755)

    assert not ip.forced_binary_still_usable(result)
    assert not marker.exists()


def test_forced_binary_refusals_name_the_key_and_the_path(tmp_path, executable):
    path, _ = executable
    plain = path.parent / "plain"
    plain.write_text("x")
    plain.chmod(0o644)
    link = path.parent / "link"
    link.symlink_to(path)

    cases = {
        "bin/checkov": "the path is not absolute",
        str(path.parent / "missing"): "the path does not exist",
        str(plain): "the file is not executable",
        str(link): "the path is a symlink",
        str(path.parent): "the path is not a regular file",
    }

    for text, reason in cases.items():
        refusal = ip.validate_forced_binary("checkov", text)
        assert isinstance(refusal, str), text
        assert refusal.startswith(f"--binary-path checkov={text}: "), refusal
        assert reason in refusal, (text, refusal)


@pytest.mark.parametrize(
    "name, admitted",
    [
        ("checkov.exe", True),
        ("checkov.com", True),
        ("checkov.bat", True),
        ("checkov.cmd", True),
        ("CHECKOV.EXE", True),
        ("checkov", False),
        ("checkov.sh", False),
        ("checkov.py", False),
        ("checkov.ps1", False),
    ],
)
def test_on_windows_a_forced_binary_is_a_name_windows_starts(
    tmp_path, monkeypatch, name, admitted
):
    """Windows keeps no execute permission a check can read (``os.access(X_OK)`` is
    true of every file, a descriptor's stat has no execute bits), so there a forced
    binary is a program by its name: an image ``CreateProcess`` runs or a batch file
    cmd.exe runs. The mode bits are the opposite of the answer on purpose: a shell
    script with every execute bit set is no program on Windows, and a ``.cmd`` with
    none is one. The file check behind a recorded force answers the same way."""
    import hashlib

    tools = tmp_path / "tools"
    tools.mkdir()
    candidate = tools / name
    candidate.write_text("#!/bin/sh\nexit 0\n")
    candidate.chmod(0o644 if admitted else 0o755)
    recorded = ip.ForcedBinary(
        scanner_key="checkov",
        path=candidate,
        sha256=hashlib.sha256(candidate.read_bytes()).hexdigest(),
    )

    with monkeypatch.context() as host:
        host.setattr(sys, "platform", "win32")
        result = ip.validate_forced_binary("checkov", str(candidate))
        usable = ip.forced_binary_still_usable(recorded)

    if admitted:
        assert result == recorded, result
    else:
        assert result == (
            f"--binary-path checkov={candidate}: the file is not executable"
        ), result
    assert usable is admitted


def test_a_directory_the_open_refuses_is_named_as_not_a_regular_file(
    tmp_path, monkeypatch
):
    """Windows opens no directory with ``os.open`` (it answers EACCES), so there a
    directory reaches the open's error branch rather than the regular-file check on
    the descriptor. The refusal still names it for what it is."""
    directory = tmp_path / "tool-dir"
    directory.mkdir()
    real_open = os.open

    def open_as_windows_does(path, flags, *args, **kwargs):
        if os.fspath(path) == os.fspath(directory):
            raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as host:
        host.setattr(os, "open", open_as_windows_does)
        refusal = ip.validate_forced_binary("checkov", str(directory))

    assert refusal == (
        f"--binary-path checkov={directory}: the path is not a regular file"
    ), refusal


def test_an_in_tree_forced_binary_needs_the_existing_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv("ASH_ALLOW_IN_TREE_TOOLS", raising=False)
    tree = tmp_path / "tree"
    tree.mkdir()
    inside = _marker_program(tree, "checkov", tmp_path / "RAN")

    refused = ip.validate_forced_binary("checkov", str(inside), tree)
    monkeypatch.setenv("ASH_ALLOW_IN_TREE_TOOLS", "1")
    allowed = ip.validate_forced_binary("checkov", str(inside), tree)

    assert "inside the scanned source tree" in refused
    assert isinstance(allowed, ip.ForcedBinary)


def test_binary_path_entries_are_split_on_the_first_equals_and_checked_for_shape():
    parsed, errors = ip.parse_binary_path_entries(["a=/x=y", "b=", "bad", "=x", "a=/z"])

    assert parsed == {"a": "/x=y", "b": ""}
    assert len(errors) == 3
    assert any("more than once" in e for e in errors)


def test_a_forced_binary_is_recorded_atomically_and_erased_on_request(
    tmp_path, monkeypatch, executable
):
    monkeypatch.setenv("HOME", str(tmp_path))
    path, _ = executable
    forced = ip.validate_forced_binary("checkov", str(path))

    ip.record_forced_binaries([forced])
    assert set(ip.read_forced_binaries()) == {"checkov"}
    ip.record_forced_binaries([], erase=["checkov"])
    assert ip.read_forced_binaries() == {}
