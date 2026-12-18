# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The alpha-scanner CI legs are keyed off plugin metadata, not off a name list.

``.github/scripts/alpha-scanner-legs.py`` reads the image's alpha module list
(the Dockerfile's ``ASH_ALPHA_PLUGIN_MODULES``) and each module's own
``ASH_SCANNERS``. The container action loads and checks whatever it names, so a
alpha scanner reaches the leg by being listed in the image, and which registry
serves a plugin plays no part. These tests pin that, and the betterleaks pieces that
ride on it: the container leg, the nix entry and the sandbox-parity leg. The
sandbox-parity job also runs the ggshield offline test, and the last test pins the
steps that make it run there.
"""

import importlib.util
import re
from pathlib import Path

import pytest
import yaml

from tests.utils import helpers
from tests.utils.preinstalled_tools import REQUIRE_PREINSTALLED, required_tools

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/alpha-scanner-legs.py"
CONTAINER = ROOT / ".github/actions/validate-container/action.yml"
NIX = ROOT / ".github/actions/validate-nix/action.yml"
FLAKE = ROOT / "flake.nix"
UNIFIED = ROOT / ".github/workflows/ash-unified-ci.yml"
BETTERLEAKS_MODULE = "automated_security_helper.plugin_modules.ash_betterleaks_plugins"
GGSHIELD_MODULE = "automated_security_helper.plugin_modules.ash_ggshield_plugins"
GGSHIELD_TEST = "tests/integration/scanners/test_ggshield_walk_and_config_offline.py"


@pytest.fixture(scope="module")
def legs():
    spec = importlib.util.spec_from_file_location("alpha_scanner_legs", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _dockerfile(tmp_path, *values):
    path = tmp_path / "Dockerfile"
    path.write_text(
        "\n".join(f'ARG ASH_ALPHA_PLUGIN_MODULES="{v}"' for v in values) + "\n"
    )
    return path


def _steps(path):
    return yaml.safe_load(path.read_text())["runs"]["steps"]


def _step(path, name):
    return next(s for s in _steps(path) if s.get("name") == name)


#: The dummy key the integration test hands ggshield is a literal of this shape
#: (``DUMMY_KEY`` in tests/integration/scanners/test_ggshield_walk_and_config_offline.py).
#: It is no credential, so a step may carry one.
_DUMMY_KEY = re.compile(r"dummy-key-[a-z-]+")


def _names_gitguardian(node):
    return "GITGUARDIAN" in str(node).upper()


def _gitguardian_holdings(workflow, job):
    """Where the workflow, the job or one of its steps names GitGuardian.

    A key reaches a step from the step's own env, the job's or the workflow's, so
    the workflow's keys outside ``jobs`` (its env among them) and the job's keys
    outside ``steps`` (its env among them) are read whole, and so is each step. An
    env entry of a step that holds the dummy key is let through; nothing else that
    names GitGuardian is, in any scope.
    """
    held = []
    outside_jobs = {key: value for key, value in workflow.items() if key != "jobs"}
    if _names_gitguardian(outside_jobs):
        held.append("the workflow outside its jobs")
    outside_steps = {key: value for key, value in job.items() if key != "steps"}
    if _names_gitguardian(outside_steps):
        held.append("the job outside its steps")
    for step in job["steps"]:
        env = {
            name: value
            for name, value in (step.get("env") or {}).items()
            if not (_names_gitguardian(name) and _DUMMY_KEY.fullmatch(str(value)))
        }
        if _names_gitguardian({**step, "env": env}):
            held.append(f"step {step.get('name')!r}")
    return held


class TestMetadataReader:
    def test_the_image_lists_betterleaks_beside_the_other_alpha_modules(self, legs):
        modules = legs.image_modules()
        assert BETTERLEAKS_MODULE in modules
        assert len(modules) == len(set(modules))

    def test_scanner_names_come_from_the_plugins_declarations(self, legs):
        assert set(legs.module_scanners(BETTERLEAKS_MODULE)) == {"betterleaks"}
        names = {n for m in legs.image_modules() for n in legs.module_scanners(m)}
        assert {"betterleaks", "guarddog", "hadolint"} <= names

    def test_no_registry_identity_enters_the_answer(self, legs, tmp_path):
        # A module is an alpha module because the image lists it and its package
        # declares a scanner; nothing about where it was published is read. The
        # answer for a listed module is the same whatever the list's other entries.
        one = _dockerfile(tmp_path, BETTERLEAKS_MODULE)
        assert legs.image_modules(one) == [BETTERLEAKS_MODULE]
        source = SCRIPT.read_text()
        assert not re.search(r"registry|index_url|pypi", source.split('"""', 2)[2])

    def test_disagreeing_copies_of_the_list_are_refused(self, legs, tmp_path):
        path = _dockerfile(tmp_path, BETTERLEAKS_MODULE, "a.b,c.d")
        with pytest.raises(legs.LegError, match="disagree"):
            legs.image_modules(path)

    def test_no_arg_and_an_empty_list_are_refused(self, legs, tmp_path):
        path = tmp_path / "Dockerfile"
        path.write_text("FROM scratch\n")
        with pytest.raises(legs.LegError, match="no ARG"):
            legs.image_modules(path)
        with pytest.raises(legs.LegError, match="lists no module"):
            legs.image_modules(_dockerfile(tmp_path, ""))

    def test_a_module_that_declares_no_scanner_is_refused(self, legs):
        # automated_security_helper itself has no ASH_SCANNERS: the planted negative.
        with pytest.raises(legs.LegError, match="declares no scanner"):
            legs.module_scanners("automated_security_helper")

    def test_a_module_that_cannot_be_imported_is_a_clean_refusal(self, legs):
        with pytest.raises(legs.LegError, match="cannot import"):
            legs.module_scanners("automated_security_helper.no_such_plugins")

    def test_cli_args_pair_the_flag_with_each_module(self, legs, capsys):
        assert legs.main(["args"]) == 0
        lines = capsys.readouterr().out.split()
        assert lines[0::2] == ["--ash-plugin-modules"] * (len(lines) // 2)
        assert BETTERLEAKS_MODULE in lines[1::2]

    def test_cli_exits_2_on_bad_metadata(self, legs, tmp_path, capsys):
        path = _dockerfile(tmp_path, "")
        assert legs.main(["modules", "--dockerfile", str(path)]) == 2
        assert "lists no module" in capsys.readouterr().err

    def test_scanner_name_spelling(self, legs):
        class CdkNagScanner:
            pass

        assert legs.scanner_name(CdkNagScanner) == "cdk-nag"


class TestContainerLeg:
    def test_the_built_image_scan_names_no_alpha_module(self):
        run = _step(CONTAINER, "Scan with the built image")["run"]
        assert "alpha-scanner-legs.py args" in run
        assert "ash_guarddog_plugins" not in run
        assert "ash_hadolint_plugins" not in run
        assert '"${alpha_args[@]}"' in run

    def test_the_participation_list_is_not_a_hand_kept_alpha_list(self):
        run = _step(CONTAINER, "Assert every image-supplied scanner participated")[
            "run"
        ]
        assert "alpha-scanner-legs.py" in run
        # Neither an alpha scanner's name nor a literal list of them survives in
        # the list the check walks.
        listing = run.split("builtin_supplied = [", 1)[1].split("]", 1)[0]
        for name in ("betterleaks", "guarddog", "hadolint"):
            assert f'"{name}"' not in listing

    def test_a_betterleaks_leg_requires_a_finding_for_a_known_secret(self):
        step = _step(CONTAINER, "Scan with the image's betterleaks (alpha plugin)")
        run = step["run"]
        assert "--scanners betterleaks" in run
        assert 'if [ "$rc" -ne 2 ]' in run
        assert "FAIL: betterleaks reported nothing" in run
        # Derived from the metadata, like the scan above it.
        assert "alpha-scanner-legs.py args" in run
        assert "grep -x -F betterleaks" in run

    def test_the_betterleaks_fixture_secret_is_not_written_in_the_action(self):
        text = CONTAINER.read_text()
        # Assembled at run time so this file never holds the contiguous token
        # shape (the github-pat pattern) that the action must not hold either.
        fixture_secret = (
            "ghp"
            "_"
            "x7Kq9ZmP2vLw4RtYb8NcD3sFh6JgA1eUoW5i"  # pragma: allowlist secret
        )
        assert fixture_secret not in text
        assert not re.search(r"ghp_[0-9a-zA-Z]{36}", text)
        assert not re.search(r"AKIA[A-Z2-7]{16}", text)

    def test_the_leg_does_not_name_a_registry(self):
        run = _step(CONTAINER, "Scan with the image's betterleaks (alpha plugin)")[
            "run"
        ]
        assert not re.search(r"registry|core-plugin", run, re.IGNORECASE)


class TestNixEntry:
    def test_flake_supplies_betterleaks_and_records_the_version_gap(self):
        flake = FLAKE.read_text()
        assert "pkgs.betterleaks" in flake
        note = flake.split("pkgs.betterleaks", 1)[0].rsplit("\n\n", 1)[-1]
        assert "1.8.1" in note and "1.10.1" in note

    def test_nix_leg_loads_the_module_and_requires_the_scanner(self):
        text = NIX.read_text()
        assert f"--ash-plugin-modules {BETTERLEAKS_MODULE}" in text
        listing = text.split("flake_supplied = [", 1)[1].split("]", 1)[0]
        assert '"betterleaks",' in listing


class TestSandboxParityLeg:
    def test_parity_installs_loads_and_requires_betterleaks(self):
        text = UNIFIED.read_text()
        assert "ash dependencies install --tool betterleaks" in text
        assert f"betterleaks_module='  - {BETTERLEAKS_MODULE}'" in text
        # The required list names betterleaks only on the legs whose matrix row turns it on.
        assert re.search(r'required="\$required,betterleaks"', text)
        assert re.search(r"--require \"\$required\" \\", text)

    def test_parity_compares_betterleaks_on_bwrap_and_on_sandbox_exec(self):
        """Both parity legs compare betterleaks.

        The macOS sandbox-exec leg once crashed betterleaks before it wrote results and
        its matrix row switched betterleaks off. The scanner now runs under a private
        HOME there (#1132), so the row is back on, as the bwrap row always was.

        The macOS step that prints what sandbox-exec denied the scanners named
        betterleaks in its process filter while that crash was unexplained. #1173
        took the name out once the crash was fixed, because keeping it "would make a
        future betterleaks denial look expected", so the filter is pinned without it.
        """
        text = UNIFIED.read_text()
        legs = text.split("sandbox-scanner-parity:", 1)[1].split("steps:", 1)[0]
        assert re.search(r"sandbox: bwrap\n\s+betterleaks: \"true\"", legs), (
            "the bwrap leg must keep comparing betterleaks"
        )
        assert re.search(r"sandbox: sandbox-exec\n\s+betterleaks: \"true\"", legs), (
            "the sandbox-exec leg compares betterleaks since #1132"
        )
        marker = "- name: Show what sandbox-exec denied the scanners\n"
        assert marker in text, "the parity job keeps its macOS denial step"
        step = text.split(marker, 1)[1].split("- name:", 1)[0]
        filters = re.findall(r"'Sandbox: \(([^)]*)\)\\\(\[0-9\]\+\\\) deny'", step)
        assert len(filters) == 1, "the step keeps one process filter for the log"
        names = filters[0].split("|")
        assert "env" in names, "the filter keeps the processes the scanners run"
        assert "betterleaks" not in names, (
            "#1173 took betterleaks out of the denial filter after the #1132 fix"
        )

    def test_parity_runs_the_ggshield_offline_test_where_a_skip_is_a_failure(self):
        """The ggshield integration module runs on the Linux legs of the parity job.

        Its tests skip without unshare, ggshield or the pinned version, and fail
        instead where ASH_REQUIRE_REAL_SCANNER_TESTS is set. Without these steps
        every job would skip them and nothing would run them.

        The three steps come after the step that compares every scanner with and
        without the sandbox. The unshare probe can lift the AppArmor userns
        restriction for the whole runner, and after the comparison that lift cannot
        change what the comparison's bwrap ran under.

        The step that runs the module also names ggshield in
        ASH_REQUIRE_PREINSTALLED_TOOLS, which the integration suite's guard reads. A
        ggshield the install did not leave on PATH then fails the run, where it would
        have been installed again into each test's own home.
        """
        job = yaml.safe_load(UNIFIED.read_text())["jobs"]["sandbox-scanner-parity"]
        steps = job["steps"]

        def only(*needles):
            found = [
                index
                for index, step in enumerate(steps)
                if all(needle in str(step.get("run", "")) for needle in needles)
            ]
            assert len(found) == 1, (needles, found)
            return found[0]

        compare = only("python scripts/verify_sandbox_scanner_parity.py")
        probe = only("unshare -rn", "apparmor_restrict_unprivileged_userns")
        install = only("ash dependencies install --tool ggshield", GGSHIELD_MODULE)
        run = only(GGSHIELD_TEST, "--run-integration")
        assert compare < probe < install < run
        for index in (probe, install, run):
            assert steps[index].get("if") == "runner.os == 'Linux'", steps[index]
        for option in ("--no-cov", "-p no:randomly", "-n 0"):
            assert option in steps[run]["run"], option
        # The step sets the variable the guards read (tests/utils/helpers.py), to a
        # value they read as a requirement: with it a tool that is not there fails
        # the test that needs it, and without it the same test skips.
        env = steps[run]["env"]
        # Names are read into a local first: an assertion on the mapping itself
        # prints the whole mapping, values included, when it fails.
        names = set(env)
        assert helpers.REQUIRE_REAL_SCANNERS in names, sorted(names)
        assert env[helpers.REQUIRE_REAL_SCANNERS] == "1"
        required = str(env[helpers.REQUIRE_REAL_SCANNERS])
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(helpers.shutil, "which", lambda name: None)
            patched.setenv(helpers.REQUIRE_REAL_SCANNERS, required)
            with pytest.raises(pytest.fail.Exception):
                helpers.require_scanner_binary("ggshield")
            patched.delenv(helpers.REQUIRE_REAL_SCANNERS)
            with pytest.raises(pytest.skip.Exception):
                helpers.require_scanner_binary("ggshield")
        # The module the step runs takes the same variable from the same constant,
        # and a failure there has to fail the job: nothing on the step or the job
        # lets it pass.
        module = (ROOT / GGSHIELD_TEST).read_text(encoding="utf-8")
        assert "from tests.utils.helpers import REQUIRE_REAL_SCANNERS" in module
        assert not steps[run].get("continue-on-error"), steps[run]
        assert not job.get("continue-on-error")
        # The value is read the way the integration suite's guard reads it
        # (tests/utils/preinstalled_tools.py): names split on commas.
        value = str(steps[run]["env"][REQUIRE_PREINSTALLED])
        tools = required_tools({REQUIRE_PREINSTALLED: value})
        assert "ggshield" in tools, (
            f"{REQUIRE_PREINSTALLED} on the step that runs the module names "
            f"{sorted(tools)}, not ggshield"
        )

    def test_the_parity_job_holds_no_gitguardian_key_in_any_scope(self):
        """The job holds no GitGuardian key: the test gives ggshield a dummy one.

        A key reaches a step from the job's env or the workflow's as it does from the
        step's own, so all three scopes are read.
        """
        workflow = yaml.safe_load(UNIFIED.read_text())
        job = workflow["jobs"]["sandbox-scanner-parity"]
        assert _gitguardian_holdings(workflow, job) == []


_GGSHIELD_STEP = "Run the ggshield offline test"
_SECRET = {"GITGUARDIAN_API_KEY": "${{ secrets.GITGUARDIAN_API_KEY }}"}
_DUMMY = {"GITGUARDIAN_API_KEY": "dummy-key-nothing-is-sent"}


def _job_with(**step):
    return {"steps": [{"name": _GGSHIELD_STEP, **step}]}


class TestGitGuardianKeyScopes:
    """The check that the parity job holds no GitGuardian key can fail in each scope."""

    @pytest.mark.parametrize(
        ("workflow", "job", "held"),
        [
            pytest.param(
                {"env": _SECRET},
                _job_with(),
                ["the workflow outside its jobs"],
                id="workflow-env",
            ),
            pytest.param(
                {},
                {"env": _SECRET, **_job_with()},
                ["the job outside its steps"],
                id="job-env",
            ),
            pytest.param(
                {}, _job_with(env=_SECRET), [f"step {_GGSHIELD_STEP!r}"], id="step-env"
            ),
            pytest.param(
                {},
                _job_with(run="export GITGUARDIAN_API_KEY=x"),
                [f"step {_GGSHIELD_STEP!r}"],
                id="step-script",
            ),
            pytest.param(
                {},
                _job_with(env={**_DUMMY, "GITGUARDIAN_INSTANCE": "https://a.invalid"}),
                [f"step {_GGSHIELD_STEP!r}"],
                id="dummy-with-another-setting",
            ),
            pytest.param(
                {},
                {"env": _DUMMY, **_job_with()},
                ["the job outside its steps"],
                id="dummy-in-job-env",
            ),
            pytest.param({}, _job_with(env=_DUMMY), [], id="dummy-in-step-env"),
        ],
    )
    def test_a_key_is_found_in_the_scope_that_holds_it(self, workflow, job, held):
        assert _gitguardian_holdings(workflow, job) == held
