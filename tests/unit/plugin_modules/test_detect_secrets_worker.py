# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""detect-secrets runs in a worker subprocess so the scanner sandbox can wrap it.

Pins the two things the move has to preserve: the worker reports the same
collection the in-process scan built (same keys, same secrets), and the scanner
asks the sandbox for a network only when its settings verify secrets online. Also
pins that the column the worker adds is taken from the line detect-secrets
numbered, counting lines as detect-secrets counts them.
And pins where the worker parts from the in-process scan: detect-secrets'
swagger filter searches the name it is handed for "swagger", and the worker
hands it absolute names, so a root under a directory whose name holds the word
had every file skipped. The worker matches the filter against each name relative
to the root, as detect-secrets' own command line names a file, in its own
process and in the pool processes, fork and spawn alike.
"""

import json
import multiprocessing
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from automated_security_helper.utils.sandbox.policy import SandboxRequirements
from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.plugin_modules.ash_builtin.scanners.detect_secrets_scanner import (
    DetectSecretsScanner,
    DetectSecretsScannerConfig,
    DetectSecretsScanSettingsFiltersUsed,
)
from automated_security_helper.utils.detect_secrets_worker import (
    START_COLUMN_KEY,
    _start_column,
)
from tests.utils.env_assertions import environ_names, environ_value
from tests.utils.helpers import (
    CHILD_TIMEOUT_SECONDS,
    checkout_env,
    importing_this_checkout,
)
from tests.utils.refusing_proxy import (
    RecordingProxy,
    route_through,
    scrub_cloud_credentials,
)

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # pragma: allowlist secret


def _in_process(root, paths, settings):
    from detect_secrets.core.secrets_collection import SecretsCollection
    from detect_secrets.settings import transient_settings

    collection = SecretsCollection()
    collection.root = str(root)
    with transient_settings(settings):
        collection.scan_files(*paths)
    return {
        key: sorted(json.dumps(s.json(), sort_keys=True) for s in secrets)
        for key, secrets in collection.data.items()
    }


def _run_worker(tmp_path, root, paths, settings):
    """The worker's OUTPUT for one scan, started as the scanner starts it."""
    request = tmp_path / "request.json"
    output = tmp_path / "output.json"
    request.write_text(
        json.dumps(
            {"root": str(root), "baseline": None, "settings": settings, "paths": paths}
        ),
        encoding="utf-8",
    )
    subprocess.run(  # nosec B603 - fixed argv
        [
            sys.executable,
            "-m",
            "automated_security_helper.utils.detect_secrets_worker",
            str(request),
            str(output),
        ],
        check=True,
        cwd=tmp_path,
        timeout=CHILD_TIMEOUT_SECONDS,
        env=checkout_env(),
    )
    return json.loads(output.read_text(encoding="utf-8"))


@pytest.mark.integration
def test_worker_reports_the_collection_the_in_process_scan_builds(tmp_path):
    src = tmp_path / "src"
    (src / "a").mkdir(parents=True)
    (src / "a" / "one.py").write_text(f'key = "{AWS_KEY}"\n', encoding="utf-8")
    (src / "two.py").write_text(f'\n\nother = "{AWS_KEY}"\n', encoding="utf-8")
    paths = [str(p) for p in sorted(src.rglob("*.py"))]
    settings = {"plugins_used": [{"name": "AWSKeyDetector"}]}

    written = _run_worker(tmp_path, src, paths, settings)
    # The worker adds the column each secret starts at, which detect-secrets does
    # not report; everything else is the in-process collection's.
    columns = {
        (key, secret["line_number"]): secret.pop(START_COLUMN_KEY, None)
        for key, secrets in written
        for secret in secrets
    }
    from_worker = {
        key: sorted(json.dumps(s, sort_keys=True) for s in secrets)
        for key, secrets in written
    }

    expected = _in_process(src, paths, settings)
    assert expected, "the fixture should contain findings"
    assert from_worker == expected
    assert sorted(columns.values()) == [
        len('key = "') + 1,
        len('other = "') + 1,
    ], columns


#: Characters ``str.splitlines`` ends a line at and detect-secrets does not.
#: detect-secrets reads a file with universal newlines, which end a line only at
#: ``\n``, ``\r`` and ``\r\n``.
NOT_LINE_BREAKS = {
    "vertical-tab": "\v",
    "form-feed": "\f",
    "file-separator": "\x1c",
    "group-separator": "\x1d",
    "record-separator": "\x1e",
    "next-line": "\N{NEXT LINE}",
    "line-separator": "\N{LINE SEPARATOR}",
    "paragraph-separator": "\N{PARAGRAPH SEPARATOR}",
}
#: The line ends of universal newlines other than ``\n``.
LINE_BREAKS = {"carriage-return": "\r", "crlf": "\r\n"}


@pytest.mark.integration
def test_a_separator_above_the_key_keeps_its_line_and_column(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    for name, separator in {**NOT_LINE_BREAKS, **LINE_BREAKS}.items():
        text = f'a = 1{separator}b = 2\nkey = "{AWS_KEY}"\n'
        (src / f"{name}.py").write_bytes(text.encode("utf-8"))
    paths = [str(p) for p in sorted(src.glob("*.py"))]
    settings = {"plugins_used": [{"name": "AWSKeyDetector"}]}

    written = _run_worker(tmp_path, src, paths, settings)

    found = {
        Path(secret["filename"]).stem: (
            secret["line_number"],
            secret.get(START_COLUMN_KEY),
        )
        for _, secrets in written
        for secret in secrets
    }
    column = len('key = "') + 1
    assert found == {
        **dict.fromkeys(NOT_LINE_BREAKS, (2, column)),
        **dict.fromkeys(LINE_BREAKS, (3, column)),
    }


@pytest.mark.unit
def test_a_file_is_read_only_as_far_as_the_line_asked_for(tmp_path):
    source = tmp_path / "long.py"
    source.write_text(
        f'key = "{AWS_KEY}"\n' + "x = 1\n" * 1000 + f'other = "{AWS_KEY}"\n',
        encoding="utf-8",
    )
    cache = {}

    def column(line_number):
        secret = SimpleNamespace(
            secret_value=AWS_KEY, line_number=line_number, filename=str(source)
        )
        return _start_column(secret, cache)

    assert column(1) == len('key = "') + 1
    assert len(cache[str(source)]) == 1
    assert column(1002) == len('other = "') + 1
    assert len(cache[str(source)]) == 1002
    assert column(1) == len('key = "') + 1
    assert len(cache[str(source)]) == 1002


def _scanner(tmp_path):
    ctx = PluginContext(
        source_dir=tmp_path,
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    return DetectSecretsScanner(context=ctx, config=DetectSecretsScannerConfig())


@pytest.mark.unit
def test_no_network_unless_secrets_are_verified_online(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    scanner = _scanner(tmp_path)
    assert scanner.sandbox_requirements.network is False
    assert isinstance(scanner.sandbox_requirements, SandboxRequirements)

    scanner.config.options.scan_settings.filters_used = [
        DetectSecretsScanSettingsFiltersUsed(
            path="detect_secrets.filters.common.is_ignored_due_to_verification_policies",
            min_level=2,
        )
    ]
    assert scanner.sandbox_requirements.network is True


#: AWS's documentation placeholder secret key, in parts so that this file holds no
#: key-shaped literal for ASH's own detect-secrets self-scan to report.
_SECRET_KEY_PARTS = ("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCY", "EXAMPLEKEY")


def _verifying_worker_run(tmp_path, verify):
    """Run the worker on a key pair with the verification filter in its settings."""
    secret = "".join(_SECRET_KEY_PARTS)
    src = tmp_path / "src"
    src.mkdir()
    target = src / "creds.py"
    target.write_text(
        f'aws_access_key_id = "{AWS_KEY}"\naws_secret_access_key = "{secret}"\n',
        encoding="utf-8",
    )
    request = {
        "root": str(src),
        "baseline": None,
        "settings": {
            "plugins_used": [{"name": "AWSKeyDetector"}],
            "filters_used": [
                {
                    "path": "detect_secrets.filters.common.is_ignored_due_to_verification_policies",
                    "min_level": 2,
                }
            ],
        },
        "paths": [str(target)],
    }
    if verify is not None:
        request["verify"] = verify
    request_file = tmp_path / "request.json"
    output = tmp_path / "output.json"
    request_file.write_text(json.dumps(request), encoding="utf-8")
    subprocess.run(  # nosec B603 - fixed argv
        [
            sys.executable,
            "-m",
            "automated_security_helper.utils.detect_secrets_worker",
            str(request_file),
            str(output),
        ],
        check=True,
        cwd=tmp_path,
        env=checkout_env(),
        timeout=CHILD_TIMEOUT_SECONDS,
    )
    return json.loads(output.read_text(encoding="utf-8"))


@pytest.mark.parametrize("verify", [False, None], ids=["verify-false", "no-verify-key"])
@pytest.mark.integration
def test_the_worker_sends_no_request_unless_the_scan_may_verify(
    tmp_path, monkeypatch, verify
):
    """The scanner removes the filter when verification may not run; the worker
    also refuses the requests, so a filter that reaches it anyway sends nothing.
    The secret is still reported, as unverified.

    The variable is stated as "0", the value a scan that may verify states, so
    the verify gate is the only thing left that can refuse: with the variable
    absent a run refuses on that alone and these cases would pass whatever
    verify said."""
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV

    scrub_cloud_credentials(monkeypatch)
    monkeypatch.setenv(REFUSE_HTTP_ENV, "0")
    proxy = RecordingProxy()
    route_through(monkeypatch, proxy)
    try:
        scanned = _verifying_worker_run(tmp_path, verify)
    finally:
        proxy.close()

    assert proxy.external_requests() == [], proxy.requests
    assert scanned and scanned[0][1], "the key was not reported"


@pytest.mark.integration
def test_the_worker_refuses_when_a_verifying_scans_variable_is_lost(
    tmp_path, monkeypatch
):
    """A scan that may verify states ASH_DETECT_SECRETS_REFUSE_HTTP as "0". A
    worker started with verify true but no variable (an executor or an environment
    filter dropped it) refuses the requests all the same and reports the secret
    unverified: a lost variable fails safe, never open."""
    scrub_cloud_credentials(monkeypatch)
    _without_refusal_variable(monkeypatch)
    proxy = RecordingProxy()
    route_through(monkeypatch, proxy)
    try:
        scanned = _verifying_worker_run(tmp_path, True)
    finally:
        proxy.close()

    assert proxy.external_requests() == [], proxy.requests
    assert scanned and scanned[0][1], "the key was not reported"


@pytest.mark.integration
def test_control_the_worker_verifies_when_the_scan_may(tmp_path, monkeypatch):
    """Control: with verify true and the variable stated as "0", as the scanner
    states it for a scan that may verify, the same run asks the issuer (the
    refusing local proxy answers), which shows the runs above would have sent a
    request."""
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV

    scrub_cloud_credentials(monkeypatch)
    monkeypatch.setenv(REFUSE_HTTP_ENV, "0")
    proxy = RecordingProxy()
    route_through(monkeypatch, proxy)
    try:
        _verifying_worker_run(tmp_path, True)
    finally:
        proxy.close()

    assert any("sts.amazonaws.com" in line for line in proxy.external_requests()), (
        proxy.requests
    )


# ---------------------------------------------------------------------------
# Pool processes started with 'spawn' (macOS, Windows)
# ---------------------------------------------------------------------------

#: Runs the worker as on macOS and Windows: multiprocessing's 'spawn' start method,
#: which the worker's own switch to 'fork' (Linux only) cannot override here.
_SPAWN_WORKER = """
import multiprocessing, runpy, sys
multiprocessing.set_start_method("spawn", force=True)
_set = multiprocessing.set_start_method
multiprocessing.set_start_method = (
    lambda method, force=False: None if method == "fork" else _set(method, force=force)
)
sys.argv = ["detect_secrets_worker", sys.argv[1], sys.argv[2]]
runpy.run_module(
    "automated_security_helper.utils.detect_secrets_worker",
    run_name="__main__",
    alter_sys=True,
)
"""


def _spawn_pool_run(tmp_path, monkeypatch, refuse_env, verify=False):
    """Three files, so detect-secrets scans them in a pool.

    ``refuse_env`` is the variable's value as the caller states it ("1" for a scan
    that may not verify, "0" for one that may, as the scanner states it), or None
    for a caller that states nothing."""
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV

    scrub_cloud_credentials(monkeypatch)
    proxy = RecordingProxy()
    route_through(monkeypatch, proxy)
    if refuse_env is None:
        # The worker runs in a child process, so it cannot change this one's
        # environment; the helper is the one idiom for an absent variable.
        _without_refusal_variable(monkeypatch)
    else:
        monkeypatch.setenv(REFUSE_HTTP_ENV, refuse_env)
    secret = "".join(_SECRET_KEY_PARTS)
    src = tmp_path / "src"
    src.mkdir()
    paths = []
    for index in range(3):
        target = src / f"creds{index}.py"
        target.write_text(
            f'aws_access_key_id = "{AWS_KEY}"\naws_secret_access_key = "{secret}"\n',
            encoding="utf-8",
        )
        paths.append(str(target))
    request = tmp_path / "request.json"
    output = tmp_path / "output.json"
    request.write_text(
        json.dumps(
            {
                "root": str(src),
                "baseline": None,
                "settings": {
                    "plugins_used": [{"name": "AWSKeyDetector"}],
                    "filters_used": [
                        {
                            "path": "detect_secrets.filters.common.is_ignored_due_to_verification_policies",
                            "min_level": 2,
                        }
                    ],
                },
                "paths": paths,
                "verify": verify,
            }
        ),
        encoding="utf-8",
    )
    try:
        subprocess.run(  # nosec B603 - fixed argv
            [
                sys.executable,
                "-c",
                importing_this_checkout(_SPAWN_WORKER),
                str(request),
                str(output),
            ],
            check=True,
            cwd=tmp_path,
            timeout=300,
        )
    finally:
        proxy.close()
    return proxy, json.loads(output.read_text(encoding="utf-8"))


@pytest.mark.integration
def test_spawned_pool_processes_send_no_request_either(tmp_path, monkeypatch):
    """The scanner starts the worker with ASH_DETECT_SECRETS_REFUSE_HTTP=1; pool
    processes started with 'spawn' import the worker again and refuse too."""
    proxy, scanned = _spawn_pool_run(tmp_path, monkeypatch, refuse_env="1")

    assert proxy.external_requests() == [], proxy.requests
    assert len(scanned) == 3, scanned


@pytest.mark.integration
def test_spawned_pool_processes_refuse_without_a_variable_from_the_caller(
    tmp_path, monkeypatch
):
    """A caller that starts the worker directly, with verify false and no
    ASH_DETECT_SECRETS_REFUSE_HTTP in its environment, still gets a refusal in the
    spawned pool processes: the worker sets the variable itself before it scans."""
    proxy, scanned = _spawn_pool_run(tmp_path, monkeypatch, refuse_env=None)

    assert proxy.external_requests() == [], proxy.requests
    assert len(scanned) == 3, scanned


@pytest.mark.integration
def test_spawned_pool_processes_refuse_when_the_request_does_not_verify_whatever_the_variable_says(
    tmp_path, monkeypatch
):
    """The variable stated as "0" (a scan that may verify) with a request that
    does not verify: the verify gate alone must refuse, so a worker that read the
    variable and ignored the request would send here."""
    proxy, scanned = _spawn_pool_run(
        tmp_path, monkeypatch, refuse_env="0", verify=False
    )

    assert proxy.external_requests() == [], proxy.requests
    assert len(scanned) == 3, scanned


@pytest.mark.integration
def test_spawned_pool_processes_refuse_when_a_verifying_scans_variable_is_lost(
    tmp_path, monkeypatch
):
    """A scan that may verify states the variable as "0"; an executor or an
    environment filter that drops it leaves the worker and its spawned pool
    processes with nothing to say the scan may verify, so they refuse and report
    the secrets unverified rather than send them to their issuer."""
    proxy, scanned = _spawn_pool_run(
        tmp_path, monkeypatch, refuse_env=None, verify=True
    )

    assert proxy.external_requests() == [], proxy.requests
    assert len(scanned) == 3, scanned


@pytest.mark.integration
def test_control_spawned_pool_processes_verify_when_the_scan_may(tmp_path, monkeypatch):
    """Control: with verify true and the variable stated as "0", as the scanner
    states it for a scan that may verify, the spawned pool processes ask the
    issuer, which shows the runs above would have sent a request."""
    proxy, _ = _spawn_pool_run(tmp_path, monkeypatch, refuse_env="0", verify=True)

    assert any(ISSUER_HOST in line for line in proxy.external_requests()), (
        proxy.requests
    )


ISSUER_HOST = "sts.amazonaws.com"


@pytest.mark.parametrize("verify", [False, True])
@pytest.mark.unit
def test_the_scanner_starts_the_worker_with_the_refusal_unless_it_may_verify(
    tmp_path, monkeypatch, verify
):
    from automated_security_helper.utils import subprocess_utils
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV

    seen = {}

    def record(command, *args, **kwargs):
        seen["env"] = kwargs.get("env")
        return {"returncode": 1, "stdout": "", "stderr": "not run"}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", record)
    scanner = _scanner(tmp_path)
    scanner._secrets_collection.root = str(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(Exception):
        scanner._scan_in_worker(
            baseline=None,
            scan_paths=[],
            scan_settings_dict={"plugins_used": [{"name": "AWSKeyDetector"}]},
            work_dir=work,
            scan_timeout=None,
            verify=verify,
        )

    env = seen["env"]
    env_is_a_dict = isinstance(env, dict)
    assert env_is_a_dict, "the scanner passed no environment mapping"
    refusal = env.get(REFUSE_HTTP_ENV)
    # Always stated, never absent: "0" is the one value the worker reads as
    # "this scan may verify", and "1" is the refusal. This test pins only what
    # the scanner states; how the worker reads the value, and what it does when
    # the variable is absent, is tested beside the worker (the spawned-pool
    # controls above drive the real worker under each shape).
    assert refusal == ("0" if verify else "1"), refusal


@pytest.mark.unit
def test_a_verifying_worker_does_not_inherit_the_refusal_from_the_parent(
    tmp_path, monkeypatch
):
    """With the variable set to "1" in the parent, the environment handed to a
    verify=True worker carries the scanner's own "0", not the parent's value."""
    from automated_security_helper.utils import subprocess_utils
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV

    seen = {}

    def record(command, *args, **kwargs):
        seen["env"] = kwargs.get("env")
        return {"returncode": 1, "stdout": "", "stderr": "not run"}

    monkeypatch.setattr(subprocess_utils, "run_command_with_output_handling", record)
    monkeypatch.setenv(REFUSE_HTTP_ENV, "1")
    scanner = _scanner(tmp_path)
    scanner._secrets_collection.root = str(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(Exception):
        scanner._scan_in_worker(
            baseline=None,
            scan_paths=[],
            scan_settings_dict={"plugins_used": [{"name": "AWSKeyDetector"}]},
            work_dir=work,
            scan_timeout=None,
            verify=True,
        )

    env_is_a_dict = isinstance(seen["env"], dict)
    assert env_is_a_dict, "the scanner passed no environment mapping"
    refusal = seen["env"].get(REFUSE_HTTP_ENV)
    assert refusal == "0"


def _without_refusal_variable(monkeypatch):
    """Remove the refusal variable for this test and make pytest put it back.

    ``monkeypatch.delenv(name, raising=False)`` on an ABSENT key records no undo
    entry (pytest records one only when the key exists), so a test that relies
    on run() restoring the absent case would, if that restore regressed, leave
    ASH_DETECT_SECRETS_REFUSE_HTTP=1 in os.environ for the rest of the session;
    every later worker started without an explicit env would refuse at import,
    and the regression would surface as an unrelated "the control sent no
    request" failure. Setting the variable first forces the undo record, so the
    teardown restores the absent key whatever the test under it did.
    """
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV

    monkeypatch.setenv(REFUSE_HTTP_ENV, "")
    monkeypatch.delenv(REFUSE_HTTP_ENV)


def _in_process_run_request(tmp_path, verify):
    src = tmp_path / "src"
    src.mkdir()
    return {
        "root": str(src),
        "baseline": None,
        "settings": {"plugins_used": [{"name": "AWSKeyDetector"}]},
        "paths": [],
        "verify": verify,
    }


@pytest.mark.parametrize("preset", [None, "0", "1"], ids=["absent", "was-0", "was-1"])
@pytest.mark.integration
def test_run_leaves_the_refusal_variable_as_it_found_it(tmp_path, monkeypatch, preset):
    """run() sets the variable for the pool it starts and puts it back afterwards."""
    from automated_security_helper.utils import detect_secrets_worker
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV

    # run() also replaces HTTPAdapter.send for the process; undo that after the test.
    from requests.adapters import HTTPAdapter

    monkeypatch.setattr(HTTPAdapter, "send", HTTPAdapter.send)
    if preset is None:
        _without_refusal_variable(monkeypatch)
    else:
        monkeypatch.setenv(REFUSE_HTTP_ENV, preset)

    detect_secrets_worker.run(_in_process_run_request(tmp_path, verify=False))

    assert environ_value(REFUSE_HTTP_ENV) == preset


@pytest.mark.unit
def test_run_sets_the_refusal_variable_while_the_pool_runs(tmp_path, monkeypatch):
    """Control for the cell above: during the scan the variable is "1", so the
    restore is not satisfied by run() never setting it."""
    from automated_security_helper.utils import detect_secrets_worker
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV
    from detect_secrets.core.secrets_collection import SecretsCollection
    from requests.adapters import HTTPAdapter

    monkeypatch.setattr(HTTPAdapter, "send", HTTPAdapter.send)
    _without_refusal_variable(monkeypatch)
    seen = {}

    def scan_files(self, *paths):
        seen["during"] = os.environ.get(REFUSE_HTTP_ENV)

    monkeypatch.setattr(SecretsCollection, "scan_files", scan_files)

    detect_secrets_worker.run(_in_process_run_request(tmp_path, verify=False))

    assert seen["during"] == "1"
    assert REFUSE_HTTP_ENV not in environ_names()


@pytest.mark.integration
def test_importing_the_worker_module_in_ash_refuses_nothing(tmp_path):
    """The variable acts only in the worker's own processes: ASH imports the module
    for its constant, and must keep its own HTTP working whatever its environment."""
    from automated_security_helper.utils.detect_secrets_worker import REFUSE_HTTP_ENV

    probe = (
        "import automated_security_helper.utils.detect_secrets_worker\n"
        "from requests.adapters import HTTPAdapter\n"
        "print(HTTPAdapter.send.__name__)\n"
    )
    result = subprocess.run(  # nosec B603 - fixed argv
        [sys.executable, "-c", importing_this_checkout(probe)],
        capture_output=True,
        text=True,
        check=True,
        cwd=tmp_path,
        env={**os.environ, REFUSE_HTTP_ENV: "1"},
        timeout=CHILD_TIMEOUT_SECONDS,
    )

    assert result.stdout.strip() == "send", result.stdout


# ---------------------------------------------------------------------------
# detect-secrets' swagger filter, matched below the scan root
# ---------------------------------------------------------------------------

#: The library filter that skips a file whose name holds "swagger", spelled out
#: rather than read from the worker, so these tests run against a worker that
#: does not name it.
SWAGGER_FILTER_PATH = "detect_secrets.filters.heuristic.is_swagger_file"
#: The settings ASH hands the worker by default: plugins and no
#: ``filters_used``, so detect-secrets' default filters run, this one among them.
DEFAULT_FILTERS_RUN = {"plugins_used": [{"name": "AWSKeyDetector"}]}
#: An operator's own ``filters_used`` that lists the filter, as listing the
#: default filters does.
SWAGGER_FILTER_LISTED = {
    "plugins_used": [{"name": "AWSKeyDetector"}],
    "filters_used": [{"path": SWAGGER_FILTER_PATH}],
}
#: Only detect-secrets' two always-on filters: the swagger filter does not run.
SWAGGER_FILTER_OFF = {"plugins_used": [{"name": "AWSKeyDetector"}], "filters_used": []}
#: The two ways the filter runs.
FILTER_RUNS = [DEFAULT_FILTERS_RUN, SWAGGER_FILTER_LISTED]
FILTER_RUN_IDS = ["default", "listed"]


@pytest.fixture
def in_process_run(monkeypatch):
    """The worker's run() in this process, without its process-wide side
    effects (the requests patch, the start-method switch), with the refusal
    variable put back however run() leaves it."""
    from automated_security_helper.utils import detect_secrets_worker

    monkeypatch.setattr(detect_secrets_worker, "refuse_http_requests", lambda: None)
    monkeypatch.setattr(multiprocessing, "set_start_method", lambda *a, **k: None)
    _without_refusal_variable(monkeypatch)
    return detect_secrets_worker.run


def _write_key(root, name):
    """Write AWS_KEY into ``root/name`` (``/``-separated) and return the path."""
    target = root.joinpath(*name.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(f'key = "{AWS_KEY}"\n', encoding="utf-8")
    return target


def _reported(written, root):
    """Each record of the worker's OUTPUT as (name below ``root``, line), sorted."""
    return sorted(
        (
            Path(os.path.relpath(record["filename"], root)).as_posix(),
            record.get("line_number"),
        )
        for _key, records in written
        for record in records
    )


def _scan_one(run, root, name, settings):
    """Scan the one file ``root/name`` in this process. One file, so the scan
    takes the lone-file branch and starts no pool."""
    target = _write_key(root, name)
    written = run(
        {
            "root": str(root),
            "baseline": None,
            "settings": settings,
            "paths": [str(target)],
            "verify": False,
        }
    )
    return _reported(written, root)


@pytest.mark.parametrize("settings", FILTER_RUNS, ids=FILTER_RUN_IDS)
@pytest.mark.unit
def test_a_plain_root_reports_the_key_under_either_setting(
    tmp_path, in_process_run, settings
):
    """Control for the cells below: under a root whose path holds no such word
    the file is reported, whether the filter runs by default or is listed."""
    root = tmp_path / "plain" / "src"
    assert "swagger" not in str(root), "the test's own directory holds the word"
    assert _scan_one(in_process_run, root, "app.py", settings) == [("app.py", 1)]


@pytest.mark.parametrize("settings", FILTER_RUNS, ids=FILTER_RUN_IDS)
@pytest.mark.parametrize(
    "parts",
    [("petstore-swagger", "src"), ("swagger",)],
    ids=["below-a-named-directory", "root-itself-named"],
)
@pytest.mark.unit
def test_a_root_below_a_directory_whose_name_holds_the_word_reports_as_a_plain_root(
    tmp_path, in_process_run, settings, parts
):
    """detect-secrets' swagger filter searches the name it is handed, and the
    worker hands absolute names, so a root anywhere under a directory whose name
    holds "swagger" had every file skipped. Below the root this file is
    ``app.py``, so it is reported as under a plain root."""
    assert "swagger" not in str(tmp_path), "the test's own directory holds the word"
    plain = _scan_one(in_process_run, tmp_path / "plain" / "src", "app.py", settings)
    assert plain == [("app.py", 1)], "the control found nothing"
    named = _scan_one(in_process_run, tmp_path.joinpath(*parts), "app.py", settings)
    assert named == plain


@pytest.mark.parametrize(
    "name", ["swagger/app.py", "api-swagger.py"], ids=["directory", "file-name"]
)
@pytest.mark.unit
def test_a_name_inside_the_root_holding_the_word_is_still_skipped(
    tmp_path, in_process_run, name
):
    """The filter's reach as detect-secrets' command line applies it: a name
    inside the scanned tree that holds the word is skipped, by default and when
    listed. With the filter off the same file is reported, so the skip is the
    filter's and not the fixture's."""
    root = tmp_path / "plain" / "src"
    assert "swagger" not in str(root), "the test's own directory holds the word"
    assert _scan_one(in_process_run, root, name, SWAGGER_FILTER_OFF) == [(name, 1)]
    assert _scan_one(in_process_run, root, name, DEFAULT_FILTERS_RUN) == []
    assert _scan_one(in_process_run, root, name, SWAGGER_FILTER_LISTED) == []


@pytest.mark.unit
def test_run_leaves_the_library_filter_set_as_it_found_it(tmp_path, in_process_run):
    """The filter is off for the scan only: after run() detect-secrets' settings
    hold it exactly when they did before, for the next caller in this process."""
    from detect_secrets.settings import get_settings

    before = SWAGGER_FILTER_PATH in get_settings().filters
    _scan_one(
        in_process_run,
        tmp_path / "petstore-swagger" / "src",
        "app.py",
        DEFAULT_FILTERS_RUN,
    )
    assert (SWAGGER_FILTER_PATH in get_settings().filters) == before


def _two_key_files(root):
    """Two files holding AWS_KEY, so detect-secrets scans them in its pool."""
    return [str(_write_key(root, name)) for name in ("one.py", "nested/two.py")]


@pytest.mark.parametrize("settings", FILTER_RUNS, ids=FILTER_RUN_IDS)
@pytest.mark.integration
def test_pool_processes_match_the_filter_below_the_root(tmp_path, settings):
    """Two files go through detect-secrets' process pool, whose processes are
    configured from the worker's settings: they must not apply the filter to the
    absolute names either."""
    assert "swagger" not in str(tmp_path), "the test's own directory holds the word"
    reported = {}
    for label, root in (
        ("plain", tmp_path / "plain" / "src"),
        ("named", tmp_path / "petstore-swagger" / "src"),
    ):
        run_dir = tmp_path / f"{label}-run"
        run_dir.mkdir()
        written = _run_worker(run_dir, root, _two_key_files(root), settings)
        reported[label] = _reported(written, root)
    assert reported["plain"] == [("nested/two.py", 1), ("one.py", 1)], reported
    assert reported["named"] == reported["plain"]


def _run_spawned_worker(run_dir, root, paths, settings):
    """The worker's OUTPUT for one scan whose pool processes start with 'spawn',
    as on macOS and Windows (``_SPAWN_WORKER``)."""
    request = run_dir / "request.json"
    output = run_dir / "output.json"
    request.write_text(
        json.dumps(
            {"root": str(root), "baseline": None, "settings": settings, "paths": paths}
        ),
        encoding="utf-8",
    )
    subprocess.run(  # nosec B603 - fixed argv
        [
            sys.executable,
            "-c",
            importing_this_checkout(_SPAWN_WORKER),
            str(request),
            str(output),
        ],
        check=True,
        cwd=run_dir,
        timeout=300,
    )
    return json.loads(output.read_text(encoding="utf-8"))


@pytest.mark.integration
def test_spawned_pool_processes_match_the_filter_below_the_root(tmp_path):
    """A spawned pool process imports detect-secrets afresh and is configured
    only from the settings it is handed, so the filter the worker turned off must
    be off there too."""
    assert "swagger" not in str(tmp_path), "the test's own directory holds the word"
    root = tmp_path / "petstore-swagger" / "src"
    run_dir = tmp_path / "spawn-run"
    run_dir.mkdir()
    written = _run_spawned_worker(
        run_dir, root, _two_key_files(root), DEFAULT_FILTERS_RUN
    )
    assert _reported(written, root) == [("nested/two.py", 1), ("one.py", 1)]
