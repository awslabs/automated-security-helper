# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every tool, image and Jenkins plugin the CI runners use is pinned.

WHY THIS EXISTS
---------------
The Docs CI Runners workflow downloads the runners (nektos/act, gitlab-ci-local,
Jenkinsfile Runner, the AWS CodeBuild local agent script, the CircleCI CLI), installs
the Nx package its Nx leg runs, pulls the images they run, and loads Jenkins plugins, on
every run. Each comes from one committed manifest,
tests/integration/docs/ci_runners/runners.toml, and install_tools.py checks every
download against it. An entry without a sha256, a tag-only image, or a plugin
fetched through the update center's resolver would let a run use whatever those names
point at that day, so this file fails the manifest instead.

The manifest's format:

* ``[tools.<name>]``: ``version``, ``url`` (https), ``sha256`` (64 lowercase hex),
  ``license``, ``source`` (where the checksum came from), and ``executable``, the
  program to run, as a relative POSIX path inside the tool's install directory (for a
  file that is not an archive, its file name);
* ``[tools.<name>]`` of an npm package, the one tool that is not a download:
  ``version`` (a plain MAJOR.MINOR.PATCH), ``integrity`` (``sha512-`` and the base64 of
  64 bytes, as npm writes it into a lock file), ``registry`` (https), ``before`` (a UTC
  instant, which holds the package's dependencies to what the registry published before
  it), ``license``, ``source`` and ``executable`` (the link npm makes under
  ``node_modules/.bin``), and no ``url`` and no ``sha256``. An entry that holds any of
  ``integrity``, ``registry`` and ``before`` is an npm package entry, and every other
  tool entry is a download;
* ``[images.<name>]``: ``ref`` (``<name>@sha256:<64 hex>``, no tag), ``license`` (a
  license name, or "unknown"), ``source``; one of them is the Dockerfile's base image
  at its pinned digest;
* ``[jenkins.cores.lts]``: the current LTS WAR, ``war_url`` and ``war_sha256``, the
  ``java`` major version it runs on, and ``plugins = "jenkins/plugins-lts.toml"``;
* ``[jenkins.cores.bundled]``: the core Jenkinsfile Runner's release is built against,
  ``core_version``, ``java``, and ``plugins = "jenkins/plugins-bundled.toml"``.

Both cores carry ``core_version``, ``war_url`` (that version's WAR on get.jenkins.io),
``war_sha256``, ``java`` and ``plugins``: the release's zip holds the launcher only, so
the bundled core's WAR is pinned too.

Each plugins file is a full closure for its core: ``[[plugin]]`` entries with ``name``,
``version``, the exact ``.hpi`` ``url``, ``sha256`` and the ``dependencies`` that
version declares (the non-optional ones), each of which is itself an entry, or, for
the bundled core only, listed in a top-level ``bundled`` list of plugins the release
already ships. The release ships none, so that list is present and empty.

No url in the manifest, the plugins files or the two scripts is plain http.

WHAT THIS DOES NOT CHECK
------------------------
That a checksum is the right one for its URL: that needs the network, and each entry
says in ``source`` where its value was read. Nor that an npm package's integrity is the
one its registry publishes for that version. Nor that a plugin's ``dependencies`` are
the ones its version declares: they are taken as recorded when the closure was
resolved, and only checked against the closure here, not derived again. Nor an npm
package's dependencies: ``before`` holds them to what the registry published before an
instant, and nothing pins them by hash.
"""

from __future__ import annotations

import ast
import base64
import importlib.util
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import pytest

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_RUNNERS = REPO_ROOT / "tests" / "integration" / "docs" / "ci_runners"
MANIFEST = CI_RUNNERS / "runners.toml"
CORES = ("lts", "bundled")
LEG_RUNNERS = (
    "act",
    "gitlab-ci-local",
    "jenkinsfile-runner-lts",
    "jenkinsfile-runner-bundled",
    "codebuild-agent",
    "circleci",
    "nx",
)
SHA256 = re.compile(r"[0-9a-f]{64}")
#: <registry host>/<path>@sha256:<digest>, or a Docker Hub <path>@sha256:<digest>; a tag
#: is not allowed, digest or not.
IMAGE_REF = re.compile(
    r"(?:[a-z0-9.-]+\.[a-z]{2,}(?::[0-9]+)?/)?[a-z0-9._-]+(?:/[a-z0-9._-]+)*"
    r"@sha256:[0-9a-f]{64}"
)
#: The plugins the docs' Jenkinsfile needs: a declarative pipeline (pipeline-model-
#: definition, on workflow-job and workflow-cps), its sh step (workflow-durable-task-step),
#: archiveArtifacts (a core step run through workflow-basic-steps) and junit.
PAGE_PLUGINS = (
    "pipeline-model-definition",
    "workflow-job",
    "workflow-cps",
    "workflow-durable-task-step",
    "workflow-basic-steps",
    "junit",
)
#: Jenkinsfile Runner's last release and the core it ships (its pom.xml at the tag:
#: jenkins.version 2.375.4, java.level 11).
JFR_RELEASE = "1.0-beta-32"
JFR_CORE = "2.375.4"
JFR_JAVA = "11"


def _rel(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def _toml(path: Path) -> dict:
    if not path.is_file():
        pytest.fail(f"missing {_rel(path)}, a manifest of the CI runners' pins")
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _manifest() -> dict:
    """runners.toml, read in each test, so a missing file fails each test on its own."""
    return _toml(MANIFEST)


def _nonempty_str(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _https(url) -> bool:
    return (
        isinstance(url, str)
        and url.startswith("https://")
        and not re.search(r"\s", url)
    )


def _checks():
    """scripts/docs_checks.py, loaded by path under the name the docs tests share."""
    name = "_ash_docs_checks"
    if name not in sys.modules:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        spec = importlib.util.spec_from_file_location(
            name, REPO_ROOT / "scripts" / "docs_checks.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


#: The url file names install_tools.py unpacks; any other file is installed as is.
ARCHIVE_SUFFIXES = (".tar.gz", ".tgz", ".zip")


def _relative_posix_path(value) -> bool:
    """A relative POSIX path, written plainly: no leading /, no .. or . segment, no
    empty segment, no backslash."""
    if not (isinstance(value, str) and value) or "\\" in value:
        return False
    return all(part not in ("", ".", "..") for part in value.split("/"))


#: The keys only an npm package entry has. An entry that holds any of them is one, and
#: is held to the npm rules and to none of the download rules; install_tools.py reads an
#: entry the same way.
NPM_KEYS = ("integrity", "registry", "before")
#: An exact version: three numbers with no leading zero, and no range, tag or
#: prerelease.
PLAIN_VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
#: sha512-, then the base64 of a 64-byte hash: 86 characters and ==.
INTEGRITY = re.compile(r"sha512-([A-Za-z0-9+/]{86}==)")
#: A UTC instant: a date, a time, an optional fraction of a second, and Z.
INSTANT = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.[0-9]{1,9})?Z"
)
#: Where npm links the programs of the packages it installs.
NPM_BIN_DIR = "node_modules/.bin/"


def _is_npm_entry(entry: dict) -> bool:
    return any(key in entry for key in NPM_KEYS)


def _integrity_ok(value) -> bool:
    match = INTEGRITY.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return False
    try:
        return len(base64.b64decode(match.group(1), validate=True)) == 64
    except ValueError:
        return False


def _instant_ok(value) -> bool:
    match = INSTANT.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return False
    try:
        datetime(*(int(part) for part in match.groups()))
    except ValueError:
        return False
    return True


def _registry_ok(value) -> bool:
    """An https url that names a host and holds no space, credential, query or
    fragment."""
    if not _https(value) or "?" in value or "#" in value:
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return bool(parts.hostname) and parts.username is None and parts.password is None


def _download_pin_problems(name: str, entry: dict) -> list[str]:
    """What is wrong with a tool that is a download, pinned by sha256 to an https url."""
    problems = []
    if not _nonempty_str(entry.get("version")):
        problems.append(f"tools.{name}: no version")
    if not _https(entry.get("url")):
        problems.append(f"tools.{name}: url {entry.get('url')!r} is not https")
    if not (isinstance(entry.get("sha256"), str) and SHA256.fullmatch(entry["sha256"])):
        problems.append(
            f"tools.{name}: sha256 {entry.get('sha256')!r} is not 64 lowercase hex"
        )
    for key in ("license", "source"):
        if not _nonempty_str(entry.get(key)):
            problems.append(f"tools.{name}: no {key}")
    return problems


def _npm_pin_problems(name: str, entry: dict) -> list[str]:
    """What is wrong with a tool that is an npm package: pinned by an exact version and
    by the integrity of its tarball, from an https registry, with its dependencies held
    to what the registry published before an instant. It has no url and no sha256."""
    where = f"tools.{name}"
    problems = []
    for key in ("url", "sha256"):
        if key in entry:
            problems.append(f"{where}: an npm package entry has no {key}")
    version = entry.get("version")
    if not (isinstance(version, str) and PLAIN_VERSION.fullmatch(version)):
        problems.append(
            f"{where}: version {version!r} is not a plain MAJOR.MINOR.PATCH"
        )
    if not _integrity_ok(entry.get("integrity")):
        problems.append(
            f"{where}: integrity {entry.get('integrity')!r} is not sha512- and the"
            " base64 of 64 bytes"
        )
    if not _registry_ok(entry.get("registry")):
        problems.append(
            f"{where}: registry {entry.get('registry')!r} is not an https url that"
            " names a host, with no credential, query or fragment"
        )
    if not _instant_ok(entry.get("before")):
        problems.append(
            f"{where}: before {entry.get('before')!r} is not a UTC instant that exists"
        )
    for key in ("license", "source"):
        if not _nonempty_str(entry.get(key)):
            problems.append(f"{where}: no {key}")
    executable = entry.get("executable")
    if not (
        _relative_posix_path(executable)
        and executable.startswith(NPM_BIN_DIR)
        and "/" not in executable[len(NPM_BIN_DIR) :]
    ):
        problems.append(
            f"{where}: executable {executable!r} is not a link directly under"
            f" {NPM_BIN_DIR}"
        )
    return problems


def test_every_tool_is_pinned_by_sha256_to_an_https_url():
    """Every tool that is a download. An npm package tool has no url and no sha256, and
    the next test holds it to its own rules."""
    tools = _manifest().get("tools")
    assert isinstance(tools, dict) and tools, (
        "runners.toml has no [tools.<name>] tables"
    )
    downloads = {
        name: entry for name, entry in tools.items() if not _is_npm_entry(entry)
    }
    assert downloads, "runners.toml has no tool that is a download"
    problems = [
        problem
        for name, entry in downloads.items()
        for problem in _download_pin_problems(name, entry)
    ]
    assert not problems, problems


def _the_npm_pin_rules_flag_what_they_must_and_pass_what_they_must_not() -> None:
    """Control for the npm rules, so that none of them can pass a manifest it should
    refuse: a whole entry passes, each variation that is still right passes, and each
    mistake is flagged with the key it is in named. The base64 values are made here and
    not written out."""

    def integrity(size: int, prefix: str = "sha512-") -> str:
        return prefix + base64.b64encode(bytes(range(size))).decode()

    whole = {
        "version": "1.2.3",
        "integrity": integrity(64),
        "registry": "https://registry.example.invalid/",
        "before": "2026-01-02T03:04:05.678Z",
        "license": "MIT",
        "source": "the registry's document for the version",
        "executable": "node_modules/.bin/tool",
    }
    assert _npm_pin_problems("tool", whole) == []
    right = {
        "version": ["0.0.0", "10.20.30"],
        "registry": [
            "https://registry.example.invalid",
            "https://registry.example.invalid:4873/npm/",
        ],
        "before": [
            "2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05.5Z",
            "2026-01-02T03:04:05.123456789Z",
            "2028-02-29T00:00:00.000Z",
        ],
        "executable": ["node_modules/.bin/tool-2", "node_modules/.bin/t.js"],
    }
    for key, values in right.items():
        for value in values:
            problems = _npm_pin_problems("tool", dict(whole, **{key: value}))
            assert problems == [], (key, value, problems)

    user, secret = "someone", "something"
    registry = whole["registry"]
    wrong = {
        "version": [
            "1.2",
            "1.2.3.4",
            "^1.2.3",
            "~1.2.3",
            "1.2.x",
            "1.2.3-beta.1",
            "1.2.3+build",
            "01.2.3",
            "v1.2.3",
            "latest",
            "1.2.3 ",
            "",
            123,
            None,
        ],
        "integrity": [
            integrity(20, "sha1-"),
            integrity(32, "sha256-"),
            integrity(63),
            integrity(65),
            integrity(64, "SHA512-"),
            integrity(64) + " ",
            integrity(64)[:-2],
            integrity(64, ""),
            "",
            123,
            None,
        ],
        "registry": [
            registry.replace("https:", "http:"),
            registry.replace("https:", "ftp:"),
            registry.replace("https://", ""),
            "https://",
            "https:///path",
            f"https://{user}:{secret}@registry.example.invalid/",
            f"https://{user}@registry.example.invalid/",
            registry + "?token=1",
            registry + "?",
            registry + "#fragment",
            registry + " ",
            "https://registry .example.invalid/",
            "",
            7,
            None,
        ],
        "before": [
            "2026-13-01T16:00:00.000Z",
            "2026-02-30T16:00:00.000Z",
            "2027-02-29T16:00:00.000Z",
            "2026-12-01T24:00:00.000Z",
            "2026-12-01T16:60:00.000Z",
            "2026-12-01 16:00:00.000Z",
            "2026-12-01T16:00:00.000",
            "2026-12-01T16:00:00.000+00:00",
            "2026-12-01T16:00:00.1234567890Z",
            "2026-12-01",
            "yesterday",
            "",
            20261201,
            None,
        ],
        "executable": [
            "tool",
            "node_modules/tool/bin/tool.js",
            "node_modules/.bin/",
            "node_modules/.bin/a/b",
            "../node_modules/.bin/tool",
            "/node_modules/.bin/tool",
            "node_modules\\.bin\\tool",
            "",
            None,
        ],
        "license": ["", "  ", None],
        "source": ["", "  ", None],
    }
    for key, values in wrong.items():
        for value in values:
            problems = _npm_pin_problems("tool", dict(whole, **{key: value}))
            assert problems and all(key in problem for problem in problems), (
                key,
                value,
                problems,
            )
    for key in wrong:
        without = {k: v for k, v in whole.items() if k != key}
        problems = _npm_pin_problems("tool", without)
        assert problems and any(key in problem for problem in problems), (key, problems)
    for key in ("url", "sha256"):
        beside = dict(whole, **{key: "https://registry.example.invalid/x"})
        problems = _npm_pin_problems("tool", beside)
        assert any(f"no {key}" in problem for problem in problems), (key, problems)

    # What makes an entry an npm package entry, and what leaves it a download.
    for key in NPM_KEYS:
        assert _is_npm_entry({key: whole[key]}), key
    assert not _is_npm_entry({"version": "1", "url": "u", "sha256": "0" * 64})
    assert not _is_npm_entry({})
    assert _is_npm_entry({"url": "u", "sha256": "0" * 64, "registry": registry})
    # An entry stripped of its npm keys is a download, and is flagged as one.
    stripped = {k: v for k, v in whole.items() if k not in NPM_KEYS}
    assert not _is_npm_entry(stripped)
    assert _download_pin_problems("tool", stripped)


def test_every_npm_package_tool_is_pinned_by_integrity_to_an_https_registry():
    _the_npm_pin_rules_flag_what_they_must_and_pass_what_they_must_not()
    tools = _manifest().get("tools")
    assert isinstance(tools, dict) and tools, (
        "runners.toml has no [tools.<name>] tables"
    )
    packages = {name: entry for name, entry in tools.items() if _is_npm_entry(entry)}
    assert packages, (
        "runners.toml has no npm package tool: a [tools.<name>] with integrity,"
        " registry and before, for the Nx leg"
    )
    problems = [
        problem
        for name, entry in packages.items()
        for problem in _npm_pin_problems(name, entry)
    ]
    assert not problems, problems


#: The Nx package the Nx leg installs and runs, as runners.toml pins it. The integrity
#: and the before instant are held by the rules above and not written out here: the
#: install tests read the integrity from the manifest, and a pin that moves is one
#: manifest edit and one edit of the version here.
NX_VERSION = "24.1.0"
NPM_REGISTRY = "https://registry.npmjs.org/"


def test_the_nx_tool_is_the_pinned_nx_package_from_the_npm_registry():
    entry = _manifest().get("tools", {}).get("nx")
    assert isinstance(entry, dict), "runners.toml has no [tools.nx]"
    assert _is_npm_entry(entry), "tools.nx is an npm package entry, not a download"
    assert entry.get("version") == NX_VERSION
    assert entry.get("registry") == NPM_REGISTRY
    assert entry.get("license") == "MIT"
    assert entry.get("executable") == f"{NPM_BIN_DIR}nx"
    assert _npm_pin_problems("nx", entry) == []


def test_every_tool_names_the_program_to_run_inside_its_install_dir():
    """install_tools.py installs each tool under <bin-dir>/<name>/ and checks that
    ``executable`` is there; the runners' launchers run that path. An npm package tool
    has no url, so its program is the link npm makes under node_modules/.bin, which
    _npm_pin_problems holds it to."""
    for ok in (
        "act",
        "bin/jenkinsfile-runner",
        "circleci-cli_1.5.0_linux_amd64/circleci",
    ):
        assert _relative_posix_path(ok), ok
    for bad in (
        "",
        "/usr/bin/act",
        "../act",
        "bin/../act",
        "bin\\act",
        "bin//act",
        "./act",
    ):
        assert not _relative_posix_path(bad), bad
    tools = _manifest().get("tools")
    assert isinstance(tools, dict) and tools, (
        "runners.toml has no [tools.<name>] tables"
    )
    problems = []
    for name, entry in tools.items():
        executable = entry.get("executable")
        if not _relative_posix_path(executable):
            problems.append(
                f"tools.{name}: executable {executable!r} is not a relative POSIX path"
                " without .."
            )
            continue
        if _is_npm_entry(entry):
            continue  # no url, so no file name to compare with
        file_name = urlsplit(str(entry.get("url", ""))).path.rsplit("/", 1)[-1]
        if not file_name.endswith(ARCHIVE_SUFFIXES) and executable != file_name:
            problems.append(
                f"tools.{name}: {file_name} is installed as is, so its executable is"
                f" {file_name!r}, not {executable!r}"
            )
    assert not problems, problems


def test_every_image_is_pinned_by_digest():
    _the_image_reference_rule_refuses_every_tag()
    images = _manifest().get("images")
    assert isinstance(images, dict) and images, (
        "runners.toml has no [images.<name>] tables"
    )
    problems = []
    for name, entry in images.items():
        ref = entry.get("ref")
        if not (isinstance(ref, str) and IMAGE_REF.fullmatch(ref)):
            problems.append(
                f"images.{name}: ref {ref!r} is not <name>@sha256:<64 hex> with no tag"
            )
        for key in ("license", "source"):
            if not _nonempty_str(entry.get(key)):
                problems.append(f"images.{name}: no {key} (a license name or unknown)")
    assert not problems, problems


def _the_image_reference_rule_refuses_every_tag():
    """Control for the image rule, so it cannot pass a tag-only reference."""
    digest = "a" * 64
    for ok in (
        f"public.ecr.aws/docker/library/python@sha256:{digest}",
        f"circleci/picard@sha256:{digest}",
        f"docker.io/cimg/python@sha256:{digest}",
    ):
        assert IMAGE_REF.fullmatch(ok), ok
    for bad in (
        "python:3.12",
        "public.ecr.aws/docker/library/python:3.12",
        f"public.ecr.aws/docker/library/python:3.12@sha256:{digest}",
        f"cimg/python@sha256:{digest[:63]}",
        f"cimg/python@sha256:{digest.upper()}",
        "cimg/python",
    ):
        assert not IMAGE_REF.fullmatch(bad), bad


def _without_tag(image: str) -> str:
    """The image name without its tag. A tag follows the last /, so a registry port
    before it stays."""
    head, slash, last = image.rpartition("/")
    return head + slash + last.split(":", 1)[0]


def test_the_dockerfile_s_base_image_is_pinned_at_its_digest():
    """The CI image the GitLab pipeline builds from the repository's Dockerfile is built
    with --build-arg BASE_IMAGE=<base>@<digest>, and the allowlist check accepts that
    pull only if the manifest lists exactly that reference."""
    assert _without_tag("registry.example.com:5000/team/python:3.12") == (
        "registry.example.com:5000/team/python"
    )
    assert _without_tag("python:3.12-slim") == "python"
    assert _without_tag("public.ecr.aws/docker/library/python") == (
        "public.ecr.aws/docker/library/python"
    )
    defaults = _checks().dockerfile_arg_defaults(
        (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    )
    (base,) = defaults["BASE_IMAGE"]
    (digest,) = defaults["BASE_IMAGE_DIGEST"]
    assert isinstance(base, str) and isinstance(digest, str), (base, digest)
    expected = f"{_without_tag(base)}@{digest}"
    refs = [entry.get("ref") for entry in _manifest().get("images", {}).values()]
    assert expected in refs, (
        f"no [images.<name>] has ref {expected!r}, the Dockerfile's BASE_IMAGE at its"
        f" BASE_IMAGE_DIGEST; the manifest has {refs}"
    )


def test_the_lts_core_is_a_war_from_get_jenkins_io_pinned_by_sha256():
    core = _manifest().get("jenkins", {}).get("cores", {}).get("lts")
    assert isinstance(core, dict), "runners.toml has no [jenkins.cores.lts]"
    url = core.get("war_url")
    assert _https(url), url
    parts = urlsplit(url)
    assert parts.hostname == "get.jenkins.io", url
    assert re.fullmatch(r"/war-stable/\d+\.\d+\.\d+/jenkins\.war", parts.path), (
        f"{url} is not a war-stable (LTS) release's jenkins.war"
    )
    assert isinstance(core.get("war_sha256"), str) and SHA256.fullmatch(
        core["war_sha256"]
    )
    java = core.get("java")
    assert isinstance(java, str) and java.isdigit() and int(java) >= 17, java
    assert core.get("plugins") == "jenkins/plugins-lts.toml"


def test_the_bundled_core_is_the_one_jenkinsfile_runner_ships():
    manifest = _manifest()
    core = manifest.get("jenkins", {}).get("cores", {}).get("bundled")
    assert isinstance(core, dict), "runners.toml has no [jenkins.cores.bundled]"
    assert core.get("core_version") == JFR_CORE
    assert core.get("java") == JFR_JAVA
    assert core.get("plugins") == "jenkins/plugins-bundled.toml"
    runners = [
        entry
        for entry in manifest.get("tools", {}).values()
        if "jenkinsfile-runner" in str(entry.get("url", ""))
    ]
    assert [entry.get("version") for entry in runners] == [JFR_RELEASE], (
        "one Jenkinsfile Runner, its last release, whose core the bundled leg uses"
    )


@pytest.mark.parametrize("core", CORES)
def test_each_core_pins_its_own_war_by_version_and_sha256(core):
    """The release's zip holds the launcher only, so each core names its version and
    pins that version's WAR, and the url's version is the core's version."""
    entry = _manifest().get("jenkins", {}).get("cores", {}).get(core)
    assert isinstance(entry, dict), f"runners.toml has no [jenkins.cores.{core}]"
    keys = ("core_version", "war_url", "war_sha256", "java", "plugins")
    assert not [key for key in keys if key not in entry], (
        f"jenkins.cores.{core} lacks {[key for key in keys if key not in entry]}"
    )
    version = entry["core_version"]
    assert isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version), version
    assert (
        entry["war_url"] == f"https://get.jenkins.io/war-stable/{version}/jenkins.war"
    )
    assert isinstance(entry["war_sha256"], str) and SHA256.fullmatch(
        entry["war_sha256"]
    ), entry["war_sha256"]
    assert isinstance(entry["java"], str) and entry["java"].isdigit(), entry["java"]
    assert entry["plugins"] == f"jenkins/plugins-{core}.toml"


def _plugins(manifest: dict, core: str) -> tuple[list[dict], list[str], dict]:
    rel = manifest["jenkins"]["cores"][core]["plugins"]
    document = _toml(CI_RUNNERS / rel)
    entries = document.get("plugin")
    assert isinstance(entries, list) and entries, f"{rel} has no [[plugin]] entries"
    return entries, list(document.get("bundled", [])), document


@pytest.mark.parametrize("core", CORES)
def test_each_core_has_a_full_plugin_closure_of_exact_hpi_files(core):
    entries, bundled, document = _plugins(_manifest(), core)
    if core == "lts":
        assert "bundled" not in document, (
            "the LTS core is a bare WAR, so its closure lists every plugin it loads"
        )
    names = [entry.get("name") for entry in entries]
    assert len(names) == len(set(names)), f"a plugin is listed twice: {names}"
    available = set(names) | set(bundled)
    problems = []
    for entry in entries:
        name, version, url = entry.get("name"), entry.get("version"), entry.get("url")
        if not (_nonempty_str(name) and _nonempty_str(version)):
            problems.append(f"{entry}: needs name and version")
            continue
        if not _https(url):
            problems.append(f"{name}: url {url!r} is not https")
            continue
        parts = urlsplit(url)
        if (
            parts.hostname == "updates.jenkins.io"
            or "/latest/" in parts.path
            or parts.query
        ):
            problems.append(f"{name}: {url} goes through the update center's resolver")
        if not parts.path.endswith(f"/{name}/{version}/{name}.hpi"):
            problems.append(f"{name}: {url} is not the .hpi of {name} {version}")
        if not (
            isinstance(entry.get("sha256"), str) and SHA256.fullmatch(entry["sha256"])
        ):
            problems.append(f"{name}: sha256 is not 64 lowercase hex")
        dependencies = entry.get("dependencies")
        if not (
            isinstance(dependencies, list)
            and all(isinstance(d, str) for d in dependencies)
        ):
            problems.append(f"{name}: dependencies must be a list of plugin names")
            continue
        missing = sorted(set(dependencies) - available)
        if missing:
            problems.append(
                f"{name} {version} depends on {missing}, which the closure lacks"
            )
    for plugin in PAGE_PLUGINS:
        if plugin not in available:
            problems.append(
                f"the docs' Jenkinsfile needs {plugin}, which the closure lacks"
            )
    if "junit" not in names:
        problems.append(
            "junit is not in Jenkinsfile Runner's release, so it is an entry"
        )
    assert not problems, problems


def test_the_bundled_closure_says_the_release_ships_no_plugins():
    """The release's zip has no plugins, so the bundled file says so with an explicit,
    empty ``bundled`` list, and every plugin the core loads is an entry. The LTS file
    has no ``bundled`` key at all."""
    manifest = _manifest()
    _entries, _bundled, document = _plugins(manifest, "bundled")
    assert "bundled" in document and document["bundled"] == [], (
        f"plugins-bundled.toml needs bundled = [], not {document.get('bundled', '<absent>')!r}"
    )
    _entries, _bundled, lts = _plugins(manifest, "lts")
    assert "bundled" not in lts


# ---------------------------------------------------------------------------
# install_tools.py uses the manifest and nothing else
# ---------------------------------------------------------------------------


def _install_tools():
    path = CI_RUNNERS / "install_tools.py"
    if not path.is_file():
        pytest.fail(f"missing {_rel(path)}, which installs the pinned tools")
    name = "_ash_ci_runners_install_tools"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name], path


def test_install_tools_maps_every_leg_to_pins_in_the_manifest():
    manifest = _manifest()
    module, _ = _install_tools()
    pins = getattr(module, "RUNNER_PINS", None)
    assert isinstance(pins, dict), "install_tools.py defines no RUNNER_PINS"
    assert set(pins) == set(LEG_RUNNERS)

    def exists(key: str) -> bool:
        node = manifest
        for part in key.split("."):
            if not isinstance(node, dict) or part not in node:
                return False
            node = node[part]
        return isinstance(node, dict)

    named = {key for keys in pins.values() for key in keys}
    assert all(exists(key) for key in named), sorted(k for k in named if not exists(k))
    every = {f"tools.{n}" for n in manifest.get("tools", {})}
    every |= {f"images.{n}" for n in manifest.get("images", {})}
    every |= {
        f"jenkins.cores.{c}" for c in manifest.get("jenkins", {}).get("cores", {})
    }
    assert every <= named, f"pins no leg uses: {sorted(every - named)}"
    assert "jenkins.cores.lts" in pins["jenkinsfile-runner-lts"]
    assert "jenkins.cores.bundled" in pins["jenkinsfile-runner-bundled"]


def test_install_tools_maps_the_nx_leg_to_the_nx_package_and_nothing_else():
    """The Nx leg installs the pinned package and nothing more: it pulls no image and
    takes no Jenkins core, so it needs no pull log and no Jenkins directory."""
    module, _ = _install_tools()
    pins = getattr(module, "RUNNER_PINS", None)
    assert isinstance(pins, dict), "install_tools.py defines no RUNNER_PINS"
    assert tuple(pins.get("nx", ())) == ("tools.nx",), pins.get("nx")


#: Strings that would mean resolving a plugin or a dependency at run time.
RESOLVERS = (
    "updates.jenkins.io",
    "update-center",
    "updatecenter",
    "repo.jenkins-ci.org",
    "maven",
    "mvn",
    "jenkins-plugin-manager",
)


def test_install_tools_resolves_nothing_at_run_time():
    """No string the code holds names the update center, a Maven repository, or the
    plugin manager, which resolves dependencies from the update center. Comments may."""
    _module, path = _install_tools()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    # Docstrings and other bare string statements are prose, like comments.
    prose = {
        id(child.value)
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
        if isinstance(child, ast.Expr)
        and isinstance(child.value, ast.Constant)
        and isinstance(child.value.value, str)
    }
    strings = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in prose
    ]
    found = sorted(
        {word for text in strings for word in RESOLVERS if word in text.lower()}
    )
    assert not found, f"install_tools.py holds {found}"


#: Words that would make the npm install global, run it through corepack, or run it as
#: root: the Nx package goes into its own directory, with the npm the VM has.
GLOBAL_INSTALL_WORDS = ("-g", "--global", "--location=global", "corepack", "sudo")


def _global_install_words(source: str) -> list[str]:
    """The GLOBAL_INSTALL_WORDS that are a word of a string constant of ``source``, as a
    command line built from it would hold them. Docstrings and other bare string
    statements are prose, like comments."""
    tree = ast.parse(source)
    prose = {
        id(child.value)
        for node in ast.walk(tree)
        for child in ast.iter_child_nodes(node)
        if isinstance(child, ast.Expr)
        and isinstance(child.value, ast.Constant)
        and isinstance(child.value.value, str)
    }
    return sorted(
        {
            word
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in prose
            for word in node.value.split()
            if word in GLOBAL_INSTALL_WORDS
        }
    )


def test_install_tools_never_installs_globally_or_through_corepack_or_as_root():
    prose_only = (
        '"""A docstring that says never -g, never corepack, never sudo."""\n'
        'ARGV = ["npm", "install", "--prefix", "p", "--save-exact", "nx@1.2.3"]\n'
    )
    assert _global_install_words(prose_only) == []
    for word in GLOBAL_INSTALL_WORDS:
        source = f'ARGV = ["npm", "install", {word!r}, "nx"]\n'
        assert _global_install_words(source) == [word], word
    assert _global_install_words('RUN = "sudo npm install nx"\n') == ["sudo"]
    _module, path = _install_tools()
    found = _global_install_words(path.read_text(encoding="utf-8"))
    assert not found, f"install_tools.py holds {found}"


def _string_constants(path: Path) -> list[str]:
    """Every string constant in a Python file, docstrings and f-string parts included."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


def test_no_url_the_runners_use_is_plain_http():
    """Every download is https. The pinned files are read whole, comments included;
    the two scripts by their string constants."""
    problems = []
    for path in (
        MANIFEST,
        CI_RUNNERS / "jenkins" / "plugins-lts.toml",
        CI_RUNNERS / "jenkins" / "plugins-bundled.toml",
    ):
        if not path.is_file():
            pytest.fail(f"missing {_rel(path)}")
        if "http://" in path.read_text(encoding="utf-8").lower():
            problems.append(f"{_rel(path)} has a plain http url")
    for stem in ("install_tools", "image_allowlist"):
        path = CI_RUNNERS / f"{stem}.py"
        if not path.is_file():
            pytest.fail(f"missing {_rel(path)}")
        found = [text for text in _string_constants(path) if "http://" in text.lower()]
        if found:
            problems.append(f"{_rel(path)} holds plain http in {found}")
    assert not problems, problems
