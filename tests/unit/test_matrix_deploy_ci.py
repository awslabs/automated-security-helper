# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The CI deploy-pattern collector: CI systems, reusable workflows and CI recipes.

scripts/_matrix_deploy_ci.py builds three matrices from the code the project already
holds: the CI systems the docs checks know (one row per ``CI_KINDS`` member), the
reusable workflows under .github/workflows (every workflow whose ``on:`` holds
``workflow_call``), and the CI recipes the CI pages show (the first complete pipeline of
each kind on its page, for every kind that ``NO_RECIPE`` does not list). A collector
that built rows from whatever it found would pass every positive test below, so the
tests plant what must change a cell or be refused: a fixture page whose GitLab block
names another Python, another run mode or no run mode, a recipe with one tool, runtime
or apt package taken out or its apt line continued over two lines, an Azure agent image
on Windows or one the label table does not list, a Jenkins agent label that names
another platform, a CI kind or a ``workflow_call`` workflow with no row, a
``NO_RECIPE`` entry for no kind or for a page with no pipeline, a cited fact whose
needle is gone, a ``runs-on`` label that the runner-label table does not list, a
pipeline marked as run by no runner, a leg that names a page with no pipeline of its
kind, a legs job with an ``if:``, a caller that passes container on no pull request, an
Nx page whose workflow has no leg for it. Each plant has a control beside it that shows
the same tree passing, so a refusal is the plant's and not the fixture's.

The fixtures are small trees in a temporary directory. The collector is given a small
registry and display table to read them against, so a fixture holds two CI kinds, not
eight, and a test that wants the real tree reads REPO_ROOT instead. The real-tree tests
derive what they expect from the docs checks' own runner census and from the Docs CI
Runners legs, so a docs edit that changes what runs changes their expectation and not
their verdict; only what the pages say about themselves (an image, a Python, a tool
list) is pinned.

The pure parts need no ASH. The readers load the scanner registers through the
install-route reader, ``scripts/_install_routes.py``, for the scanner-set cells, so the
tests that read a recipe or a scan workflow run where ASH is installed, as the
install-route tests do.

Each test imports the script it checks inside the test, so a script that is missing
fails its own tests and no others.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import re
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"

CI_DIR = "docs/content/how-to/ci"
GITLAB = f"{CI_DIR}/gitlab-ci.md"
OTHER = f"{CI_DIR}/other-ci.md"
GITHUB = f"{CI_DIR}/github-actions.md"
RUNNERS = ".github/workflows/ash-docs-ci-runners.yml"
SCAN = ".github/workflows/run-ash-security-scan.yml"
SARIF = ".github/workflows/upload-ash-sarif.yml"
CALLER = ".github/workflows/ash-repo-scan.yml"
EXTRA = ".github/workflows/ash-extra-call.yml"
CALLER_PR = ".github/workflows/ash-pr-scan.yml"
JENKINS = f"{CI_DIR}/jenkins.md"
CODEBUILD = f"{CI_DIR}/codebuild.md"
NX = f"{CI_DIR}/nx.md"

#: The eight tools every recipe installs with ``--tool``, in the order the cells list them.
TOOLS = (
    "actionlint",
    "cfn-guard",
    "cfn-nag",
    "gitleaks",
    "grype",
    "opengrep",
    "syft",
    "trivy",
)
APT = "nodejs npm ruby ruby-dev libyaml-dev"
RUNTIME_SENTENCE = "use the Node.js and npm that GitHub's Ubuntu runners include"
MATRIX_NAMES = ("ci-systems", "reusable-workflows", "ci-recipes")
#: The CI kinds whose page carries a recipe row. GitHub Actions and Nx show complete
#: pipelines too, and NO_RECIPE leaves each out of the recipes matrix.
RECIPE_KINDS = ("gitlab-ci", "jenkinsfile", "buildspec", "azure-pipelines", "circleci")
#: The tested cell of the Nx row over the fixtures' workflow: its name and its path
#: filter, with a leg for the Nx runner on the Nx page.
NX_TESTED = "tested on pull_request in Docs CI Runners, path-filtered"


def _script(name: str):
    """Import scripts/<name>.py by its plain name, as the scripts import each other."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        return __import__(name)
    finally:
        sys.path.remove(str(SCRIPTS))


def collector_module():
    return _script("_matrix_deploy_ci")


def model():
    return _script("_support_model")


def gen():
    return _script("generate_support_matrices")


def gate():
    """scripts/verify_docs_freshness.py, loaded by path as the other tests load it."""
    name = "_ash_docs_gate_for_deploy_ci"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name, SCRIPTS / "verify_docs_freshness.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# The fixture tree
# ---------------------------------------------------------------------------


def scan_line(mode="local"):
    """An ``ash scan`` command line; ``mode`` None leaves ``--mode`` out."""
    flag = "" if mode is None else f" --mode {mode}"
    return f"ash scan{flag} --no-progress --fail-on-findings"


def apt_item(apt, style):
    """The apt install item of a GitLab ``before_script``: one quoted line, a shell
    command continued with a backslash in a ``|`` scalar, or a ``>`` folded scalar."""
    update = "apt-get update -o Acquire::Retries=3"
    install = "apt-get install -y -o Acquire::Retries=3 --no-install-recommends"
    if style == "continued":
        return f"    - |\n      {update}\n      {install} \\\n        {apt}\n"
    if style == "folded":
        return f"    - >\n      {update} &&\n      {install}\n      {apt}\n"
    return f"    - '{update} && {install} {apt}'\n"


def gitlab_page(
    *,
    image="python:3.12",
    apt=APT,
    spec="automated-security-helper[cdk]",
    tools=TOOLS,
    before="",
    scans=(scan_line(),),
    apt_style="line",
):
    """A GitLab CI page with one recipe block, written the way the real page writes it."""
    flags = " ".join(f"--tool {tool}" for tool in tools)
    scripts = "".join(f"    - {line}\n" for line in scans)
    return (
        "# Run ASH in GitLab CI\n\n"
        f"{before}"
        "<!-- doctest: config kind=gitlab-ci save-as=.gitlab-ci.yml -->\n"
        "```yaml\n"
        "ash-scan:\n"
        "  stage: test\n"
        f"  image: {image}\n"
        "  variables:\n"
        f'    INSTALL_SPEC: "{spec} @ git+https://github.com/awslabs/automated-security-helper.git@v3.8.0"\n'
        "  before_script:\n"
        f"{apt_item(apt, apt_style)}"
        "    - python -m venv /opt/ash\n"
        '    - /opt/ash/bin/pip install --quiet "$INSTALL_SPEC"\n'
        f"""    - 'cd "$(mktemp -d)" && ash dependencies install {flags}'\n"""
        "  script:\n"
        f"{scripts}"
        "```\n"
    )


#: The phrase for a pipeline the page shows and no runner runs.
NOT_RUN = "documented, not run in ASH's CI"
UNRUN_MARKER = (
    "<!-- doctest: config kind=gitlab-ci runner=none "
    'reason="installs a released ASH, which the runner cannot swap for the build '
    'under test" -->\n'
)


def unrun_gitlab_block():
    """A complete GitLab pipeline its marker leaves to no runner, as the real pages mark
    the ones that install a released ASH."""
    return (
        f"{UNRUN_MARKER}"
        "```yaml\n"
        "ash-scan:\n"
        "  stage: test\n"
        "  image: python:3.12\n"
        "  script:\n"
        "    - ash scan --mode local --no-progress --fail-on-findings\n"
        "```\n\n"
    )


#: A page an ``act`` leg names that is no guide page. The real workflow runs the GitHub
#: Actions pipelines of getting-started/ci.md and scale-large-repos.md as well.
SECOND = "docs/content/getting-started/ci.md"
LEGS_WITH_SECOND = (("gitlab-ci-local", GITLAB), ("act", GITHUB), ("act", SECOND))
LEGS_WITHOUT_SECOND = (("gitlab-ci-local", GITLAB), ("act", GITHUB))
#: The legs of a workflow that runs the Nx page on the Nx runner, and one that has no
#: leg for it.
LEGS_WITH_NX = (("gitlab-ci-local", GITLAB), ("nx", NX))
LEGS_WITHOUT_NX = (("gitlab-ci-local", GITLAB),)
RUNNABLE_GITHUB_MARKER = "<!-- doctest: config kind=github-actions -->\n"
UNRUN_GITHUB_MARKER = (
    "<!-- doctest: config kind=github-actions runner=none "
    'reason="installs a released ASH, which the runner cannot swap for the build '
    'under test" -->\n'
)


def github_block(marker=RUNNABLE_GITHUB_MARKER):
    """A complete GitHub Actions workflow that calls the reusable scan workflow."""
    return (
        f"\n{marker}"
        "```yaml\n"
        "name: ASH\n"
        "on:\n"
        "  pull_request:\n"
        "jobs:\n"
        "  ash:\n"
        "    uses: awslabs/automated-security-helper/.github/workflows/run-ash-security-scan.yml@v3.8.0\n"
        "    with:\n"
        "      ash-version: v3.8.0\n"
        "```\n\n"
    )


def second_page():
    """A page that is no guide page and holds one runnable GitHub Actions pipeline."""
    return "# Get started in CI\n" + github_block()


def with_kind(m, args, kind, label, guide, *, runners=(), events=()):
    """``args`` with one more CI kind: its display row and its registry entries."""
    registries = args["registries"]
    return {
        **args,
        "registries": m.Registries(
            kinds=registries.kinds | {kind},
            runners={**registries.runners, **({kind: runners} if runners else {})},
            events={**registries.events, **({kind: events} if events else {})},
        ),
        "display": {**args["display"], kind: m.CiSystem(label, guide)},
    }


def github_actions_args(m, *, listed=True):
    """The fixtures' registry and display table with a GitHub Actions kind added: its
    local runner is act and its guide page is GITHUB. ``listed`` puts it in
    ``no_recipe``, as the real collector lists it, which needs a complete pipeline on
    the page; a test whose GITHUB page holds none passes ``listed=False``."""
    args = with_kind(
        m,
        fixture_args(m),
        "github-actions",
        "GitHub Actions",
        GITHUB,
        runners=("act",),
        events=("pull_request", "push"),
    )
    if listed:
        args["no_recipe"] = {
            "github-actions": m.Cited(
                "the pipelines it shows call the reusable workflows",
                GITHUB,
                RUNTIME_SENTENCE,
            )
        }
    return args


#: The nx.json block of the real Nx page, the one block of it that its leg runs.
NX_JSON = (
    "{\n"
    '  "defaultBase": "main",\n'
    '  "targetDefaults": {\n'
    '    "ash-scan": {\n'
    '      "executor": "nx:run-commands",\n'
    '      "options": {\n'
    '        "command": "ash scan --mode local --no-progress --source-dir . '
    "--output-dir .ash/ash_output --fail-on-findings --fail-on-incomplete-scanners "
    '--no-allow-stale-content-db",\n'
    '        "cwd": "{projectRoot}"\n'
    "      },\n"
    '      "cache": true,\n'
    '      "inputs": [\n'
    '        "{projectRoot}/**/*",\n'
    '        "!{projectRoot}/.ash/ash_output/**/*",\n'
    '        { "runtime": "ash --version" },\n'
    '        { "runtime": "date -u +%F" }\n'
    "      ],\n"
    '      "outputs": ["{projectRoot}/.ash/ash_output"]\n'
    "    }\n"
    "  }\n"
    "}\n"
)
NX_MARKER = "<!-- doctest: config kind=nx save-as=nx.json -->\n"
#: The marker of an nx.json block that no runner runs.
NX_UNRUN_MARKER = (
    "<!-- doctest: config kind=nx save-as=nx.json runner=none "
    'reason="a plant the nx runner does not run" -->\n'
)


def nx_project_block(path, name):
    """A project file the Nx page saves into the workspace. The nx.json block runs in
    the workspace, and nothing runs the file alone."""
    return (
        f"<!-- doctest: config kind=nx save-as={path} runner=none "
        'reason="saved into the workspace the nx.json block runs in, and nothing '
        'runs it alone" -->\n'
        "```json\n"
        "{\n"
        f'  "name": "{name}",\n'
        '  "targets": {\n'
        '    "ash-scan": {}\n'
        "  }\n"
        "}\n"
        "```\n\n"
    )


def nx_page(*, marker=NX_MARKER, body=NX_JSON, projects=True):
    """The Nx page the way the real one shows it: the nx.json block with ``marker``
    and ``body``, then the two project files saved beside it, each marked as run by no
    runner."""
    text = f"# Run ASH with Nx\n\n{marker}```json\n{body}```\n\n"
    if projects:
        text += nx_project_block("apps/api/project.json", "api")
        text += nx_project_block("libs/shared/project.json", "shared")
    return text


def nx_files(legs=LEGS_WITH_NX, **page):
    """What an Nx fixture tree adds to the baseline: the page, and the Docs CI Runners
    workflow with the legs ``legs``."""
    return {NX: nx_page(**page), RUNNERS: runners_workflow(legs=legs)}


def nx_system(m):
    """The display row of the Nx kind, as the real table has it."""
    assert "nx" in m.CI_SYSTEMS, "CI_SYSTEMS has no row for the nx kind"
    return m.CI_SYSTEMS["nx"]


def nx_reason(m):
    """The reason the real recipes matrix gives for leaving the Nx kind out."""
    assert "nx" in m.NO_RECIPE, "NO_RECIPE does not leave the nx kind out"
    return m.NO_RECIPE["nx"]


def nx_args(m):
    """The fixtures' registry and display table with the Nx kind added the way the real
    tables have it: the local runner nx, the real display row, and the real reason for
    leaving it out of the recipes matrix, which holds against the fixture page."""
    system = nx_system(m)
    args = with_kind(
        m, fixture_args(m), "nx", system.label, system.guide, runners=("nx",)
    )
    args["no_recipe"] = {"nx": nx_reason(m)}
    return args


def buildspec_page(
    *,
    versions=(("python", "3.12"), ("nodejs", "22"), ("ruby", "3.3")),
    tools=TOOLS,
    key_line="runtime-versions:",
):
    """A CodeBuild page with one buildspec whose runtime-versions are ``versions``,
    under the line ``key_line`` (no such line when it is None)."""
    flags = " ".join(f"--tool {tool}" for tool in tools)
    key = "" if key_line is None else f"    {key_line}\n"
    pinned = "".join(f"      {name}: {version}\n" for name, version in versions)
    return (
        "# Run ASH in AWS CodeBuild\n\n"
        "<!-- doctest: config kind=buildspec -->\n"
        "```yaml\n"
        "version: 0.2\n"
        "env:\n"
        "  variables:\n"
        '    INSTALL_SPEC: "automated-security-helper[cdk] @ git+https://github.com/awslabs/automated-security-helper.git@v3.8.0"\n'
        "phases:\n"
        "  install:\n"
        f"{key}"
        f"{pinned}"
        "    commands:\n"
        "      - python -m venv /opt/ash\n"
        '      - /opt/ash/bin/pip install --quiet "$INSTALL_SPEC"\n'
        '      - export PATH="/opt/ash/bin:$PATH"\n'
        f'      - (cd "$(mktemp -d)" && ash dependencies install {flags})\n'
        "  build:\n"
        "    commands:\n"
        f"      - {scan_line()}\n"
        "```\n"
    )


def jenkins_page(*, label="linux", tools=TOOLS):
    """A Jenkins page with one declarative pipeline on the agent ``label``."""
    flags = " ".join(f"--tool {tool}" for tool in tools)
    return (
        "# Run ASH in Jenkins\n\n"
        "<!-- doctest: config kind=jenkinsfile -->\n"
        "```groovy\n"
        "pipeline {\n"
        f"  agent {{ label '{label}' }}\n"
        "  environment {\n"
        "    INSTALL_SPEC = 'automated-security-helper[cdk] @ git+https://github.com/awslabs/automated-security-helper.git@v3.8.0'\n"
        "  }\n"
        "  stages {\n"
        "    stage('ASH') {\n"
        "      steps {\n"
        "        sh '''\n"
        '          python3 -m venv "$WORKSPACE_TMP/ash"\n'
        '          "$WORKSPACE_TMP/ash/bin/pip" install --quiet "$INSTALL_SPEC"\n'
        '          export PATH="$WORKSPACE_TMP/ash/bin:$PATH"\n'
        f'          (cd "$WORKSPACE_TMP/tools" && ash dependencies install {flags})\n'
        f"          {scan_line()}\n"
        "        '''\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
        "```\n"
    )


def azure_page(
    *,
    vm_image="ubuntu-latest",
    python="3.12",
    apt="ruby-dev libyaml-dev",
    tools=TOOLS,
    quote='"',
    other_task=None,
):
    """An Azure Pipelines page with one pipeline. ``other_task`` is (task, versionSpec
    as written) of one more step before UsePythonVersion, such as UseRubyVersion@0."""
    flags = " ".join(f"--tool {tool}" for tool in tools)
    other = ""
    if other_task is not None:
        task, spec = other_task
        other = f"  - task: {task}\n    inputs:\n      versionSpec: {spec}\n"
    return (
        "# Run ASH in other CI systems\n\n"
        "<!-- doctest: config kind=azure-pipelines -->\n"
        "```yaml\n"
        "pool:\n"
        f"  vmImage: {vm_image}\n"
        "variables:\n"
        '  INSTALL_SPEC: "automated-security-helper[cdk] @ git+https://github.com/awslabs/automated-security-helper.git@v3.8.0"\n'
        "steps:\n"
        f"{other}"
        "  - task: UsePythonVersion@0\n"
        "    inputs:\n"
        f"      versionSpec: {quote}{python}{quote}\n"
        "  - script: |\n"
        f"      sudo apt-get update -o Acquire::Retries=3 && sudo apt-get install -y -o Acquire::Retries=3 --no-install-recommends {apt}\n"
        '      python -m venv "$(Agent.TempDirectory)/ash"\n'
        '      "$(Agent.TempDirectory)/ash/bin/pip" install --quiet "$INSTALL_SPEC"\n'
        f"  - script: ash dependencies install {flags}\n"
        "    workingDirectory: $(Agent.TempDirectory)\n"
        "  - script: ash scan --mode local --no-progress\n"
        "```\n"
    )


def guide_page(extra=""):
    return (
        "# Run ASH in GitHub Actions\n\n"
        f"cdk-nag and npm-audit {RUNTIME_SENTENCE}.\n"
        f"{extra}"
    )


def runners_workflow(
    legs=(("gitlab-ci-local", GITLAB),),
    *,
    runs_on="ubuntu-latest",
    name="Docs CI Runners",
    event="pull_request",
    paths=True,
    job_condition="",
):
    """The Docs CI Runners workflow in the shape the real one has: include-only legs.

    ``paths`` gives the event a path filter, and ``job_condition`` puts an ``if:`` on
    the legs job."""
    include = "".join(
        f"          - runner: {runner}\n            page: {page}\n"
        for runner, page in legs
    )
    filtered = '    paths:\n      - "docs/**"\n' if paths else ""
    condition = f"    if: {job_condition}\n" if job_condition else ""
    return (
        f"name: {name}\n"
        "on:\n"
        f"  {event}:\n"
        f"{filtered}"
        "  workflow_dispatch: {}\n"
        "jobs:\n"
        "  legs:\n"
        f"{condition}"
        f"    runs-on: {runs_on}\n"
        "    strategy:\n"
        "      matrix:\n"
        "        include:\n"
        f"{include}"
        "    steps:\n"
        "      - run: echo legs\n"
    )


def scan_workflow(
    *,
    mode="local",
    runner="ubuntu-latest",
    python="3.12",
    installs=(
        ("grype", "true"),
        ("cfn-nag", "true"),
        ("gitleaks", "true"),
        ("syft", "false"),
    ),
    betterleaks="false",
    uvx="automated-security-helper[cdk,symbols]",
    ruby_if="inputs.install-cfn-nag",
    extra_inputs=(),
):
    """A reusable scan workflow: inputs with defaults, a runs-on that reads the runner
    input, the uvx source with its extras and a Ruby step guarded by ``ruby_if`` (no
    guard when it is None). ``extra_inputs`` are more inputs, each (name, type, default
    as written), written with no type when the type is None."""
    guard = "" if ruby_if is None else f"        if: {ruby_if}\n"
    inputs = "".join(
        f"      install-{tool}:\n        required: false\n        default: {flag}\n"
        "        type: boolean\n"
        for tool, flag in installs
    )
    for name, kind, default in extra_inputs:
        inputs += f"      {name}:\n        required: false\n"
        inputs += f"        default: {default}\n"
        if kind is not None:
            inputs += f"        type: {kind}\n"
    return (
        'name: "ASH Security Scan"\n'
        "on:\n"
        "  workflow_call:\n"
        "    inputs:\n"
        "      ash-mode:\n"
        '        description: "Mode to run ASH in."\n'
        "        required: false\n"
        f'        default: "{mode}"\n'
        "        type: string\n"
        "      runner:\n"
        "        required: false\n"
        f'        default: "{runner}"\n'
        "        type: string\n"
        "      python-version:\n"
        "        required: false\n"
        f'        default: "{python}"\n'
        "        type: string\n"
        f"{inputs}"
        "      use-betterleaks:\n"
        "        required: false\n"
        f"        default: {betterleaks}\n"
        "        type: boolean\n"
        "jobs:\n"
        "  scan:\n"
        "    runs-on: ${{ inputs.runner }}\n"
        "    env:\n"
        f'      ASH_UVX_SOURCE: "{uvx} @ git+https://github.com/o/r@main"\n'
        "    steps:\n"
        "      - name: Set up Ruby for cfn-nag\n"
        f"{guard}"
        "        uses: ruby/setup-ruby@abcdef\n"
        "        with:\n"
        '          ruby-version: "3.3"\n'
    )


#: A workflow with no ``workflow_call`` trigger.
PLAIN_WORKFLOW = (
    "name: Plain\n"
    "on:\n"
    "  push:\n"
    "jobs:\n"
    "  j:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - run: echo\n"
)


def sarif_workflow():
    return (
        "name: Upload ASH SARIF\n"
        "on:\n"
        "  workflow_call:\n"
        "    inputs:\n"
        "      artifact-id:\n"
        "        required: false\n"
        '        default: ""\n'
        "        type: string\n"
        "      runner:\n"
        "        required: false\n"
        '        default: "ubuntu-latest"\n'
        "        type: string\n"
        "jobs:\n"
        "  upload:\n"
        "    runs-on: ${{ inputs.runner }}\n"
        "    steps:\n"
        "      - run: echo upload\n"
    )


#: The trigger lists of a caller: a pull request with no filter, with a path filter, and
#: two events that are no pull request.
ON_PULL_REQUEST = "  pull_request:\n  push:\n"
ON_FILTERED_PULL_REQUEST = "  pull_request:\n    paths:\n      - 'docs/**'\n  push:\n"
ON_DISPATCH = "  workflow_dispatch:\n"
ON_PUSH = "  push:\n"


def caller_workflow(
    *, given="      ash-mode: container\n", condition="", on_block=ON_PULL_REQUEST
):
    """A workflow of this repository that calls the scan workflow with ``given``, on
    the triggers ``on_block`` lists."""
    return (
        "name: Repo scan\n"
        "on:\n"
        f"{on_block}"
        "jobs:\n"
        "  ash:\n"
        f"{condition}"
        "    uses: ./.github/workflows/run-ash-security-scan.yml\n"
        "    with:\n"
        f"{given}"
    )


def baseline_files():
    return {
        GITLAB: gitlab_page(),
        OTHER: azure_page(),
        GITHUB: guide_page(),
        RUNNERS: runners_workflow(),
        SCAN: scan_workflow(),
        SARIF: sarif_workflow(),
    }


def plant(root: Path, replace=None, drop=()) -> Path:
    """The baseline fixture tree under ``root``, with ``replace`` files swapped in."""
    files = baseline_files()
    files.update(replace or {})
    for rel in drop:
        files.pop(rel, None)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def fixture_args(m, **override):
    """The small registry, display table and workflow list the fixtures are read against."""
    registries = m.Registries(
        kinds=frozenset({"gitlab-ci", "azure-pipelines"}),
        runners={"gitlab-ci": ("gitlab-ci-local",)},
        events={"gitlab-ci": ("push", "merge_request")},
    )
    display = {
        "gitlab-ci": m.CiSystem("GitLab CI/CD", GITLAB),
        "azure-pipelines": m.CiSystem("Azure Pipelines", OTHER),
    }
    args = {
        "registries": registries,
        "display": display,
        "workflows": {"run-ash-security-scan": GITHUB, "upload-ash-sarif": GITHUB},
        "internal": {},
        "no_recipe": {},
        "facts": {},
    }
    args.update(override)
    return args


def build(m, root, **override):
    return m.deploy_ci_matrices(root, **fixture_args(m, **override))


def cells_of(matrix, key):
    keys = [row.key for row in matrix.rows]
    row = next((row for row in matrix.rows if row.key == key), None)
    assert row is not None, f"no row {key!r}; the rows are {keys}"
    return dict(row.cells)


def runtime_fact(m):
    return m.Cited(
        "GitHub's Ubuntu runners include Node.js and npm",
        GITHUB,
        RUNTIME_SENTENCE,
        runtimes=frozenset({"node", "npm"}),
    )


@pytest.fixture(scope="module")
def real_matrices():
    """The matrices of the real tree, built once for the module.

    The build runs with no command spelling read: the model keeps its spellings in one
    set for the whole process, and a test that registered ``ash mcp`` earlier must not
    decide whether these matrices hold command text nobody read from the CLI."""
    m, md = collector_module(), model()
    with md.isolated_commands():
        built = m.deploy_ci_matrices(REPO_ROOT)
    return {matrix.name: matrix for matrix in built}


def census_of_the_real_tree(m):
    """The inputs the collector reads for the real tree, read the way the docs checks
    read them: the runner evidence, every guide page of the display table and every
    page a Docs CI Runners leg names (parsed, by path), and the runner census over
    those pages."""
    checks = m._docs_checks()
    evidence = m.read_runner_evidence(REPO_ROOT)
    names = {system.guide for system in m.CI_SYSTEMS.values()}
    names |= {page for _runner, page in evidence.legs}
    pages = {name: checks.parse_page(REPO_ROOT / name, REPO_ROOT) for name in names}
    return evidence, pages, checks.ci_runner_census(list(pages.values()))


def first_complete_block(checks, page, kind):
    """The first block of ``kind`` on ``page`` that extends no other, by the docs
    checks' own marker reader and not the collector's."""
    for block in page.blocks:
        marker = checks.ci_marker(block)
        if marker is not None and marker.kind == kind and marker.extends is None:
            return block
    return None


def expected_tested_cell(evidence, runners, run_legs):
    """The tested cell for ``runners`` when the census runs a pipeline on ``run_legs``:
    every runner needs a leg that the workflow has and a pipeline runs on."""
    if not runners:
        return "not tested"
    both = set(evidence.legs) & set(run_legs)
    if not all(any(leg[0] == runner for leg in both) for runner in runners):
        return "declared, not tested"
    cell = f"tested on {evidence.event} in {evidence.workflow}"
    return f"{cell}, path-filtered" if evidence.path_filtered else cell


# ---------------------------------------------------------------------------
# The collector and its matrices
# ---------------------------------------------------------------------------


def test_the_generator_finds_the_collector_and_its_three_matrices_have_both_views(
    tmp_path,
):
    g, m, md = gen(), collector_module(), model()
    found = [collector.name for collector in g.discover_collectors(SCRIPTS)]
    assert m.COLLECTOR.name == "deploy-ci"
    assert "deploy-ci" in found

    systems, workflows, recipes = build(m, plant(tmp_path))

    assert [x.name for x in (systems, workflows, recipes)] == [
        "ci-systems",
        "reusable-workflows",
        "ci-recipes",
    ]
    assert [x.title for x in (systems, workflows, recipes)] == [
        "CI systems",
        "Reusable workflows",
        "CI recipes",
    ]
    for matrix in (systems, workflows, recipes):
        assert matrix.columns_in(md.README) and matrix.columns_in(md.DOCS)
        md.check_readme_budget(len(matrix.columns_in(md.README)), len(matrix.rows))


def test_the_three_matrices_have_the_rows_the_fixture_holds(tmp_path):
    m = collector_module()

    systems, workflows, recipes = build(m, plant(tmp_path))

    assert {row.key for row in systems.rows} == {"gitlab-ci", "azure-pipelines"}
    assert {row.key for row in workflows.rows} == {
        "run-ash-security-scan",
        "upload-ash-sarif",
    }
    assert {row.key for row in recipes.rows} == {"gitlab-ci", "azure-pipelines"}
    assert {row.page for row in systems.rows} == {GITLAB, OTHER}
    assert {row.page for row in workflows.rows} == {GITHUB}


def test_the_collector_object_hands_the_generator_its_three_matrices():
    g, m, md = gen(), collector_module(), model()
    context = md.CollectContext(docs_root=REPO_ROOT)

    # Collecting every collector reads command spellings (the surfaces collector reads
    # `ash mcp`); isolated, they are not left registered for the tests that follow.
    with md.isolated_commands():
        own = m.COLLECTOR.collect(context)
        every = g.collect_matrices(g.discover_collectors(SCRIPTS), context)

    assert [matrix.name for matrix in own] == list(MATRIX_NAMES)
    assert set(MATRIX_NAMES) <= set(every)


def test_no_cell_header_or_note_states_a_license(tmp_path):
    m = collector_module()
    matrices = build(m, plant(tmp_path))
    text = " ".join(
        [
            *(column.header for matrix in matrices for column in matrix.columns),
            *(column.source for matrix in matrices for column in matrix.columns),
            *(note for matrix in matrices for note in matrix.notes),
            *(matrix.intro for matrix in matrices),
            *(
                cell
                for matrix in matrices
                for row in matrix.rows
                for cell in row.cells.values()
            ),
        ]
    )
    assert not re.search(r"licen[cs]e|provenance", text, re.IGNORECASE)


# ---------------------------------------------------------------------------
# CI systems
# ---------------------------------------------------------------------------


def test_a_ci_kind_added_to_the_registry_without_a_display_row_fails_totality(
    tmp_path,
):
    m, md = collector_module(), model()
    root = plant(tmp_path)
    good = fixture_args(m)["registries"]
    build(m, root)  # the control: the registry the display table covers passes
    planted = dataclasses.replace(good, kinds=good.kinds | {"planted-ci"})

    with pytest.raises(md.ModelError, match="planted-ci"):
        build(m, root, registries=planted)


def test_a_display_row_for_a_name_that_is_no_ci_kind_fails_totality(tmp_path):
    m, md = collector_module(), model()
    root = plant(tmp_path)
    display = {
        **fixture_args(m)["display"],
        "ghost-ci": m.CiSystem("Ghost CI", GITLAB),
    }

    with pytest.raises(md.ModelError, match="ghost-ci"):
        build(m, root, display=display)


def test_azure_pipelines_renders_static_checks_only_with_no_runner(tmp_path):
    m = collector_module()
    systems, _workflows, _recipes = build(m, plant(tmp_path))

    azure = cells_of(systems, "azure-pipelines")

    assert azure["docs_examples"] == "static checks only"
    assert azure["runner"] == "none"
    assert azure["events"] == "none"
    assert azure["tested"] == "not tested"
    assert azure["label"] == "Azure Pipelines"


def test_a_kind_with_a_runner_names_it_and_the_events_it_emulates(tmp_path):
    m = collector_module()
    systems, _workflows, _recipes = build(m, plant(tmp_path))

    gitlab = cells_of(systems, "gitlab-ci")

    assert gitlab["label"] == "GitLab CI/CD"
    assert gitlab["runner"] == "`gitlab-ci-local`"
    assert gitlab["events"] == "`push`, `merge_request`"
    assert gitlab["docs_examples"] == "run by its local runner"


def test_a_runner_leg_on_pull_requests_makes_the_tested_cell_name_the_workflow(
    tmp_path,
):
    m = collector_module()
    systems, _workflows, _recipes = build(m, plant(tmp_path))

    cell = cells_of(systems, "gitlab-ci")["tested"]

    assert cell == "tested on pull_request in Docs CI Runners, path-filtered"


def test_a_runner_with_no_leg_reads_declared_not_tested(tmp_path):
    m = collector_module()
    other_runner = runners_workflow(legs=(("act", GITHUB),))
    root = plant(tmp_path, {RUNNERS: other_runner})

    systems, _workflows, recipes = build(m, root)

    assert cells_of(systems, "gitlab-ci")["tested"] == "declared, not tested"
    assert cells_of(recipes, "gitlab-ci")["tested"] == "declared, not tested"


def test_a_leg_on_another_page_tests_neither_the_system_nor_the_recipe(tmp_path):
    m = collector_module()
    control, _w, control_recipes = build(m, plant(tmp_path / "control"))
    elsewhere = runners_workflow(legs=(("gitlab-ci-local", OTHER),))

    systems, _w, recipes = build(m, plant(tmp_path / "plant", {RUNNERS: elsewhere}))

    # the control: a leg on the page that holds the GitLab pipeline tests both
    assert cells_of(control, "gitlab-ci")["tested"].startswith("tested on pull_request")
    assert cells_of(control_recipes, "gitlab-ci")["tested"].startswith("tested on")
    # no GitLab pipeline runs on the page the leg names, so the leg tests no GitLab one
    cells = cells_of(systems, "gitlab-ci")
    assert cells["tested"] == "declared, not tested"
    assert cells_of(recipes, "gitlab-ci")["tested"] == "declared, not tested"
    # what the census puts on the runner's leg does not move with the workflow's legs
    assert cells["docs_examples"] == "run by its local runner"


def test_a_kind_with_a_runner_and_no_pipeline_on_any_page_reads_static_and_declared(
    tmp_path,
):
    m = collector_module()
    bare = "# Run ASH in GitLab CI\n\nNo pipeline yet.\n"

    systems, _w, recipes = build(m, plant(tmp_path, {GITLAB: bare}))

    # The workflow still has a leg for the page, but nothing runs on it.
    cells = cells_of(systems, "gitlab-ci")
    assert cells["runner"] == "`gitlab-ci-local`"
    assert cells["docs_examples"] == "static checks only"
    assert cells["tested"] == "declared, not tested"
    assert {row.key for row in recipes.rows} == {"azure-pipelines"}


def test_the_docs_runner_workflow_must_run_on_pull_requests(tmp_path):
    m, md = collector_module(), model()
    on_push = runners_workflow(event="push")

    with pytest.raises(md.ModelError, match="pull_request"):
        build(m, plant(tmp_path, {RUNNERS: on_push}))


def test_a_runs_on_label_with_no_runner_labels_entry_is_refused(tmp_path):
    m, md = collector_module(), model()
    build(m, plant(tmp_path / "control"))  # ubuntu-latest is in the table

    with pytest.raises(md.ModelError, match=r"ubuntu-99\.99"):
        build(
            m,
            plant(
                tmp_path / "plant", {RUNNERS: runners_workflow(runs_on="ubuntu-99.99")}
            ),
        )


def test_the_runner_evidence_is_read_from_the_effective_legs(tmp_path):
    m = collector_module()
    two = runners_workflow(legs=(("gitlab-ci-local", GITLAB), ("act", GITHUB)))
    evidence = m.read_runner_evidence(plant(tmp_path, {RUNNERS: two}))

    assert evidence.workflow == "Docs CI Runners"
    assert evidence.event == "pull_request"
    assert evidence.path_filtered is True
    assert evidence.legs == frozenset({("gitlab-ci-local", GITLAB), ("act", GITHUB)})


def pure_evidence(m, *legs, path_filtered=False):
    return m.RunnerEvidence(
        workflow="Docs CI Runners",
        event="pull_request",
        path_filtered=path_filtered,
        legs=frozenset(legs),
    )


def test_the_tested_cell_is_judged_by_every_runner_of_the_kind():
    m = collector_module()
    evidence = pure_evidence(m, ("a", "p.md"))
    run_legs = frozenset({("a", "p.md")})

    both = m.tested_cell(("a", "b"), evidence, run_legs)
    only_a = m.tested_cell(("a",), evidence, run_legs)

    assert both == "declared, not tested"
    assert only_a == "tested on pull_request in Docs CI Runners"
    assert m.tested_cell((), evidence, run_legs) == "not tested"


def test_a_leg_counts_only_when_the_workflow_has_it_and_a_pipeline_runs_on_it():
    m = collector_module()
    evidence = pure_evidence(m, ("a", "p.md"))
    tested = "tested on pull_request in Docs CI Runners"

    # the workflow has the leg and a pipeline of the kind runs on it
    assert m.tested_cell(("a",), evidence, frozenset({("a", "p.md")})) == tested
    # the workflow has the leg, but the pipelines of the kind run on another page
    assert (
        m.tested_cell(("a",), evidence, frozenset({("a", "q.md")}))
        == "declared, not tested"
    )
    assert m.tested_cell(("a",), evidence, frozenset()) == "declared, not tested"
    # a pipeline runs on the page, but the workflow has no leg for it
    other = pure_evidence(m, ("a", "q.md"))
    assert (
        m.tested_cell(("a",), other, frozenset({("a", "p.md")}))
        == "declared, not tested"
    )
    # a path filter is added to the cell only when the evidence says so
    filtered = pure_evidence(m, ("a", "p.md"), path_filtered=True)
    assert (
        m.tested_cell(("a",), filtered, frozenset({("a", "p.md")}))
        == f"{tested}, path-filtered"
    )


def test_the_legs_of_a_kind_are_the_runs_the_census_puts_a_pipeline_of_it_on():
    m = collector_module()
    docs = m.DocsRuns(
        {
            ("a.md", 3): m.BlockRun("jenkinsfile", m.RUNS, ("lts", "bundled")),
            ("b.md", 9): m.BlockRun("jenkinsfile", m.NOT_RUN, ()),
            ("c.md", 5): m.BlockRun("gitlab-ci", m.RUNS, ("gitlab-ci-local",)),
            ("d.md", 1): m.BlockRun("azure-pipelines", m.STATIC_ONLY, ()),
        }
    )

    assert docs.legs_of_kind("jenkinsfile") == frozenset(
        {("lts", "a.md"), ("bundled", "a.md")}
    )
    assert docs.legs_of_kind("gitlab-ci") == frozenset({("gitlab-ci-local", "c.md")})
    assert docs.legs_of_kind("azure-pipelines") == frozenset()
    assert docs.legs_of_kind("circleci") == frozenset()


def test_a_recipe_is_judged_on_its_own_page_and_on_no_other():
    m = collector_module()
    evidence = pure_evidence(m, ("gitlab-ci-local", "p.md"))
    runs = m.BlockRun("gitlab-ci", m.RUNS, ("gitlab-ci-local",))

    on_its_page = m.recipe_tested_cell(runs, evidence, "p.md")
    elsewhere = m.recipe_tested_cell(runs, evidence, "q.md")

    assert on_its_page == "tested on pull_request in Docs CI Runners"
    assert elsewhere == "declared, not tested"
    unrun = m.BlockRun("gitlab-ci", m.NOT_RUN, ())
    assert m.recipe_tested_cell(unrun, evidence, "p.md") == NOT_RUN
    static = m.BlockRun("azure-pipelines", m.STATIC_ONLY, ())
    assert m.recipe_tested_cell(static, evidence, "p.md") == "not tested"


@pytest.mark.parametrize(
    ("condition", "shown"),
    [
        ("${{ github.ref == 'refs/heads/main' }}", "github.ref == 'refs/heads/main'"),
        ("github.event_name == 'pull_request'", "github.event_name == 'pull_request'"),
        ("github.event.act == true", "github.event.act == true"),
        ("${{ github.event.act != false }}", "github.event.act != false"),
        (
            "github.event.act != true && github.ref == 'refs/heads/main'",
            "github.event.act != true && github.ref == 'refs/heads/main'",
        ),
    ],
)
def test_a_legs_job_with_an_if_condition_the_reader_cannot_evaluate_is_refused(
    tmp_path, condition, shown
):
    m, md = collector_module(), model()
    m.read_runner_evidence(plant(tmp_path / "control"))  # the control: no condition
    gated = runners_workflow(job_condition=condition)

    with pytest.raises(md.ModelError) as refused:
        m.read_runner_evidence(plant(tmp_path / "plant", {RUNNERS: gated}))

    text = str(refused.value)
    assert "has an if: condition" in text and "legs" in text, text
    # the condition is named as written, so whoever reads the refusal sees which one
    assert shown in text, text


@pytest.mark.parametrize(
    "condition",
    [
        "${{ github.event.act != true }}",
        "github.event.act != true",
        "${{   github.event.act   !=   true   }}",
        '"true"',
    ],
)
def test_a_legs_job_condition_every_pull_request_passes_reads_as_no_condition(
    tmp_path, condition
):
    m = collector_module()
    gated = runners_workflow(job_condition=condition)

    without = m.read_runner_evidence(plant(tmp_path / "without"))
    read = m.read_runner_evidence(plant(tmp_path / "with", {RUNNERS: gated}))
    plain, _w, _r = build(m, plant(tmp_path / "plain-build"))
    guarded, _w, _r = build(m, plant(tmp_path / "guarded-build", {RUNNERS: gated}))

    assert read.legs == without.legs
    assert read == without
    # and the matrix built over it says what it says with no condition at all
    assert cells_of(guarded, "gitlab-ci") == cells_of(plain, "gitlab-ci")


def test_the_path_filter_note_is_said_only_when_the_workflow_is_path_filtered(
    tmp_path,
):
    m = collector_module()
    note = (
        "The Docs CI Runners workflow is path-filtered, so a pull request that "
        "changes none of the paths it lists does not run it."
    )
    unfiltered = runners_workflow(paths=False)

    filtered, _w, _r = build(m, plant(tmp_path / "filtered"))
    plain, _w, _r = build(m, plant(tmp_path / "plain", {RUNNERS: unfiltered}))

    assert note in filtered.notes
    assert not any("path-filtered" in text for text in plain.notes)
    assert cells_of(plain, "gitlab-ci")["tested"] == (
        "tested on pull_request in Docs CI Runners"
    )


def test_the_path_filter_note_comes_before_the_cited_facts_of_the_matrix(tmp_path):
    m = collector_module()
    cited = m.Cited(
        "The {workflow} workflow is not a required check.", RUNNERS, "name: Docs CI"
    )

    systems, _w, _r = build(m, plant(tmp_path), facts={m.SYSTEMS: (cited,)})

    assert systems.notes[-1] == "The Docs CI Runners workflow is not a required check."
    assert systems.notes[-2].startswith("The Docs CI Runners workflow is path-filtered")


# ---------------------------------------------------------------------------
# Pipelines the runner census leaves to no runner
# ---------------------------------------------------------------------------


def test_a_recipe_marked_as_run_by_no_runner_reads_documented_not_run(tmp_path):
    m = collector_module()
    _s, _w, control = build(m, plant(tmp_path / "control"))
    page = gitlab_page(before=unrun_gitlab_block())

    _s, _w, planted = build(m, plant(tmp_path / "plant", {GITLAB: page}))

    before = cells_of(control, "gitlab-ci")["tested"]
    after = cells_of(planted, "gitlab-ci")["tested"]
    assert before.startswith("tested on pull_request")
    assert after == NOT_RUN
    assert any(note.startswith(f"`{NOT_RUN}`") for note in planted.notes)


def test_a_system_with_only_unrun_pipelines_is_checked_statically(tmp_path):
    m = collector_module()
    page = "# Run ASH in GitLab CI\n\n" + unrun_gitlab_block()

    systems, _w, _r = build(m, plant(tmp_path, {GITLAB: page}))
    cells = cells_of(systems, "gitlab-ci")

    # The registry still names the runner; the census puts no pipeline on its leg.
    assert cells["runner"] == "`gitlab-ci-local`"
    assert cells["docs_examples"] == "static checks only"


def test_a_system_with_only_unrun_pipelines_reads_documented_not_run(tmp_path):
    m = collector_module()
    page = "# Run ASH in GitLab CI\n\n" + unrun_gitlab_block()

    systems, _w, recipes = build(m, plant(tmp_path, {GITLAB: page}))

    # The workflow still has a leg for the runner on this page: the cell is not its.
    assert cells_of(systems, "gitlab-ci")["tested"] == NOT_RUN
    assert cells_of(recipes, "gitlab-ci")["tested"] == NOT_RUN
    assert any(note.startswith(f"`{NOT_RUN}`") for note in systems.notes)


def test_a_system_with_a_run_pipeline_beside_an_unrun_one_is_still_run(tmp_path):
    m = collector_module()
    page = gitlab_page(before=unrun_gitlab_block())

    systems, _w, _r = build(m, plant(tmp_path, {GITLAB: page}))
    cells = cells_of(systems, "gitlab-ci")

    assert cells["docs_examples"] == "run by its local runner"
    assert cells["tested"].startswith("tested on pull_request in Docs CI Runners")


# ---------------------------------------------------------------------------
# Pages the Docs CI Runners legs name
# ---------------------------------------------------------------------------


def github_cells(m, root, *, listed=True):
    """The github-actions row of the CI systems matrix for the fixture tree at ``root``.

    ``listed`` is whether the kind is in ``no_recipe``, which its guide page needs a
    complete pipeline for."""
    systems, _w, _r = build(m, root, **github_actions_args(m, listed=listed))
    return cells_of(systems, "github-actions")


def test_a_system_whose_guide_page_pipelines_are_all_unrun_is_run_by_a_leg_page(
    tmp_path,
):
    m = collector_module()
    files = {
        GITHUB: guide_page(extra=github_block(UNRUN_GITHUB_MARKER)),
        SECOND: second_page(),
        RUNNERS: runners_workflow(legs=LEGS_WITH_SECOND),
    }

    cells = github_cells(m, plant(tmp_path, files))

    # act still runs the pipeline of the second page on every pull request.
    assert cells["docs_examples"] == "run by its local runner"
    assert cells["tested"] == "tested on pull_request in Docs CI Runners, path-filtered"


def test_a_system_whose_guide_page_holds_no_pipeline_is_run_by_a_leg_page(tmp_path):
    m = collector_module()
    files = {
        GITHUB: guide_page(),
        SECOND: second_page(),
        RUNNERS: runners_workflow(legs=LEGS_WITH_SECOND),
    }

    cells = github_cells(m, plant(tmp_path, files), listed=False)

    assert cells["docs_examples"] == "run by its local runner"
    assert cells["tested"] == "tested on pull_request in Docs CI Runners, path-filtered"


def test_a_guide_page_with_no_pipeline_and_no_other_page_is_static_and_declared(
    tmp_path,
):
    m = collector_module()
    control = {
        GITHUB: guide_page(),
        SECOND: second_page(),
        RUNNERS: runners_workflow(legs=LEGS_WITH_SECOND),
    }
    alone = {GITHUB: guide_page(), RUNNERS: runners_workflow(legs=LEGS_WITHOUT_SECOND)}

    tested = github_cells(m, plant(tmp_path / "control", control), listed=False)
    cells = github_cells(m, plant(tmp_path / "plant", alone), listed=False)

    # the control: a leg on a page that holds the pipeline tests it
    assert tested["tested"].startswith("tested on pull_request in Docs CI Runners")
    # the leg names the guide page, which shows no pipeline, so nothing is run or tested
    assert cells["docs_examples"] == "static checks only"
    assert cells["tested"] == "declared, not tested"


def test_a_page_no_leg_names_does_not_decide_the_cells(tmp_path):
    m = collector_module()
    files = {
        GITHUB: guide_page(extra=github_block(UNRUN_GITHUB_MARKER)),
        SECOND: second_page(),
        RUNNERS: runners_workflow(legs=LEGS_WITHOUT_SECOND),
    }

    cells = github_cells(m, plant(tmp_path, files))

    # The second page holds a runnable pipeline, but no leg runs that page.
    assert cells["docs_examples"] == "static checks only"
    assert cells["tested"] == NOT_RUN


def test_the_recipe_cells_do_not_move_when_a_leg_names_another_page(tmp_path):
    m = collector_module()
    # GitLab's only block is marked as run by no runner; SECOND holds a runnable one.
    files = {
        GITLAB: "# Run ASH in GitLab CI\n\n" + unrun_gitlab_block(),
        SECOND: gitlab_page(),
    }
    named = {
        **files,
        RUNNERS: runners_workflow(
            legs=(("gitlab-ci-local", GITLAB), ("gitlab-ci-local", SECOND))
        ),
    }
    unnamed = {**files, RUNNERS: runners_workflow()}

    systems_without, _w, recipes_without = build(m, plant(tmp_path / "a", unnamed))
    systems_with, _w, recipes_with = build(m, plant(tmp_path / "b", named))

    # the system's cells follow the pages the legs name: SECOND is run by its leg
    before = cells_of(systems_without, "gitlab-ci")
    after = cells_of(systems_with, "gitlab-ci")
    assert before["docs_examples"] == "static checks only"
    assert before["tested"] == NOT_RUN
    assert after["docs_examples"] == "run by its local runner"
    assert after["tested"] == "tested on pull_request in Docs CI Runners, path-filtered"
    # the recipe is the block on its own page, which no runner runs, so no leg moves it
    assert cells_of(recipes_without, "gitlab-ci")["tested"] == NOT_RUN
    assert cells_of(recipes_with, "gitlab-ci")["tested"] == NOT_RUN
    assert [dict(row.cells) for row in recipes_with.rows] == [
        dict(row.cells) for row in recipes_without.rows
    ]
    assert recipes_with.notes == recipes_without.notes


def test_a_leg_that_names_a_page_that_does_not_exist_is_refused_naming_the_page(
    tmp_path,
):
    m, md = collector_module(), model()
    gone = "docs/content/gone.md"
    args = github_actions_args(m, listed=False)
    named = {SECOND: second_page(), RUNNERS: runners_workflow(legs=LEGS_WITH_SECOND)}
    build(m, plant(tmp_path / "control", named), **args)

    missing = runners_workflow(legs=(("gitlab-ci-local", GITLAB), ("act", gone)))
    with pytest.raises(md.ModelError, match=re.escape(gone)):
        build(m, plant(tmp_path / "plant", {RUNNERS: missing}), **args)


# ---------------------------------------------------------------------------
# Nx, the CI kind whose blocks are workspace files
# ---------------------------------------------------------------------------
#
# The Nx page shows one block its leg runs (nx.json) and two project files that no
# runner runs alone. Its row reads what runs from the census and what tests it from
# the workflow's legs, as every other row does, and the recipes matrix leaves it out
# because the blocks install nothing for a recipe row to read. The tests that hand the
# matrix a census it was not read from need little beyond this module's tables; the
# ones that plant a tree also need the docs checks to register the nx kind and its
# runner (CI_KINDS, CI_RUNNERS and OTHER_CONFIG_KINDS in scripts/docs_checks.py).


def test_the_display_table_has_an_nx_row_beside_circleci_for_every_ci_kind():
    m = collector_module()
    kinds = list(m.CI_SYSTEMS)

    assert nx_system(m) == m.CiSystem("Nx", NX)
    assert kinds[kinds.index("circleci") + 1] == "nx"
    assert set(kinds) == set(m._docs_checks().CI_KINDS)


def nx_census(m, first="runs"):
    """The runner census of the Nx page as DocsRuns holds it. ``first`` says what became
    of the nx.json block: "runs" (on the runner's leg), "unrun" (its marker leaves it
    to no runner) or "none" (the page holds no Nx block at all). The two project files
    are left to no runner by their markers, in the first two cases."""
    if first == "none":
        return m.DocsRuns({})
    unrun = m.BlockRun("nx", m.NOT_RUN, ())
    block = m.BlockRun("nx", m.RUNS, ("nx",)) if first == "runs" else unrun
    return m.DocsRuns({(NX, 5): block, (NX, 39): unrun, (NX, 51): unrun})


def nx_row(m, evidence, docs):
    """The Nx row of a CI systems matrix built over ``evidence`` and ``docs`` alone."""
    registries = m.Registries(
        kinds=frozenset({"nx"}), runners={"nx": ("nx",)}, events={}
    )
    systems = m.systems_matrix(registries, evidence, docs, {"nx": nx_system(m)}, {})
    (row,) = systems.rows
    return row


def test_the_nx_row_reads_its_runner_its_census_and_its_workflow_leg():
    m = collector_module()
    evidence = pure_evidence(m, ("nx", NX), path_filtered=True)

    row = nx_row(m, evidence, nx_census(m))

    assert (row.key, row.page, row.anchor) == ("nx", NX, "nx")
    assert dict(row.cells) == {
        "system": "nx",
        "label": "Nx",
        "runner": "`nx`",
        "events": "none",
        "docs_examples": "run by its local runner",
        "tested": NX_TESTED,
    }


@pytest.mark.parametrize(
    ("legs", "census", "examples", "tested"),
    [
        # the control: the workflow has the nx leg for the page, and the census runs the
        # nx.json block on it
        pytest.param(
            (("nx", NX),), "runs", "run by its local runner", NX_TESTED, id="control"
        ),
        # no leg, a leg of the runner for another page, and a leg of another runner for
        # the page: none tests an Nx pipeline, and none moves what the census runs
        pytest.param(
            (), "runs", "run by its local runner", "declared, not tested", id="no-leg"
        ),
        pytest.param(
            (("nx", OTHER),),
            "runs",
            "run by its local runner",
            "declared, not tested",
            id="leg-on-another-page",
        ),
        pytest.param(
            (("act", NX),),
            "runs",
            "run by its local runner",
            "declared, not tested",
            id="another-runners-leg",
        ),
        # the census leaves every block of the page to no runner, or holds none of the
        # kind: the leg the workflow has runs nothing
        pytest.param(
            (("nx", NX),),
            "unrun",
            "static checks only",
            NOT_RUN,
            id="every-block-left-to-no-runner",
        ),
        pytest.param(
            (("nx", NX),),
            "none",
            "static checks only",
            "declared, not tested",
            id="no-block-on-the-page",
        ),
    ],
)
def test_the_nx_row_is_tested_only_by_the_nx_leg_a_pipeline_of_the_census_runs_on(
    legs, census, examples, tested
):
    m = collector_module()
    evidence = pure_evidence(m, *legs, path_filtered=True)

    cells = dict(nx_row(m, evidence, nx_census(m, census)).cells)

    assert (cells["docs_examples"], cells["tested"]) == (examples, tested)


def test_a_planted_nx_page_the_workflow_runs_reads_run_by_its_runner_and_tested(
    tmp_path,
):
    m = collector_module()
    plain, _w, _r = build(m, plant(tmp_path / "plain"))

    systems, _w, _r = build(m, plant(tmp_path / "plant", nx_files()), **nx_args(m))

    cells = cells_of(systems, "nx")
    assert (cells["label"], cells["runner"], cells["events"]) == ("Nx", "`nx`", "none")
    # the project files the page saves are marked as run by no runner, and they leave
    # the nx.json block on its leg: the kind is run, and the workflow's leg tests it
    assert cells["docs_examples"] == "run by its local runner"
    assert cells["tested"] == NX_TESTED
    # the control: the rows beside it read as they do in a tree with no Nx page or leg
    for kind in ("gitlab-ci", "azure-pipelines"):
        assert cells_of(systems, kind) == cells_of(plain, kind)


@pytest.mark.parametrize(
    "legs",
    [
        pytest.param(LEGS_WITHOUT_NX, id="no-nx-leg"),
        pytest.param((*LEGS_WITHOUT_NX, ("nx", OTHER)), id="nx-leg-on-another-page"),
        pytest.param((*LEGS_WITHOUT_NX, ("act", NX)), id="another-runners-leg"),
    ],
)
def test_a_workflow_without_the_nx_leg_for_the_nx_page_does_not_test_the_nx_row(
    tmp_path, legs
):
    m = collector_module()
    control, _w, _r = build(m, plant(tmp_path / "control", nx_files()), **nx_args(m))

    systems, _w, _r = build(
        m, plant(tmp_path / "plant", nx_files(legs=legs)), **nx_args(m)
    )

    # the control: the workflow that has the leg tests the row
    assert cells_of(control, "nx")["tested"] == NX_TESTED
    cells = cells_of(systems, "nx")
    assert cells["tested"] == "declared, not tested"
    # what the census runs on the runner's leg does not move with the workflow's legs
    assert cells["docs_examples"] == "run by its local runner"


def test_a_planted_nx_page_whose_nx_json_block_no_runner_runs_reads_documented_not_run(
    tmp_path,
):
    m = collector_module()
    root = plant(tmp_path, nx_files(marker=NX_UNRUN_MARKER))

    systems, _w, _r = build(m, root, **nx_args(m))

    # the workflow still has the nx leg for the page, and the census puts nothing on it
    cells = cells_of(systems, "nx")
    assert cells["docs_examples"] == "static checks only"
    assert cells["tested"] == NOT_RUN
    assert any(note.startswith(f"`{NOT_RUN}`") for note in systems.notes)


def test_a_planted_nx_page_gets_no_recipe_row_and_the_recipes_notes_say_why(tmp_path):
    m = collector_module()
    root = plant(tmp_path, nx_files())

    _s, _w, recipes = build(m, root, **nx_args(m))

    assert {row.key for row in recipes.rows} == {"gitlab-ci", "azure-pipelines"}
    assert f"Nx has no row here: {nx_reason(m).text}." in recipes.notes


def test_the_recipes_inventory_lists_nx_only_while_no_recipe_does_not_leave_it_out(
    tmp_path,
):
    m = collector_module()
    args = nx_args(m)
    root = plant(tmp_path, nx_files())

    left_out = m.recipe_marker_names(root, args["display"], args["no_recipe"])
    unlisted = m.recipe_marker_names(root, args["display"], {})

    assert set(left_out) == {"gitlab-ci", "azure-pipelines"}
    assert set(unlisted) == {"gitlab-ci", "azure-pipelines", "nx"}


def test_the_reason_nx_is_left_out_of_the_recipes_is_held_against_its_page(tmp_path):
    m = collector_module()
    facts = {"no-recipe/nx": (nx_reason(m),)}
    renamed = NX_JSON.replace('"executor": "nx:run-commands"', '"executor": "nx:other"')

    held = m.check_cited(facts, plant(tmp_path / "held", nx_files()))
    moved = m.check_cited(facts, plant(tmp_path / "moved", nx_files(body=renamed)))

    assert held == []
    assert len(moved) == 1
    assert moved[0].startswith(f"no-recipe/nx: {NX} no longer holds"), moved


# ---------------------------------------------------------------------------
# Reusable workflows
# ---------------------------------------------------------------------------


def test_the_inputs_and_their_defaults_are_read_from_the_workflow(tmp_path):
    m = collector_module()
    _systems, workflows, _recipes = build(m, plant(tmp_path))

    scan = cells_of(workflows, "run-ash-security-scan")

    assert scan["mode"] == "`local`"
    assert scan["python"] == "`3.12`"
    assert scan["runner"] == "`ubuntu-latest`: GitHub's current image, Linux x86-64"
    assert scan["installs"] == "`cfn-nag`, `gitleaks`, `grype`"
    assert scan["betterleaks"] == "off by default"
    assert scan["file"] == f"`{SCAN}`"


def test_a_changed_input_default_changes_the_cell(tmp_path):
    m = collector_module()
    # no install-cfn-nag input here, so the Ruby step is left with no condition: one
    # on an input the workflow does not declare is refused
    changed = scan_workflow(
        python="3.13",
        runner="ubuntu-24.04-arm",
        installs=(("grype", "false"), ("syft", "true")),
        betterleaks="true",
        ruby_if=None,
    )

    _systems, workflows, _recipes = build(m, plant(tmp_path, {SCAN: changed}))
    scan = cells_of(workflows, "run-ash-security-scan")

    assert scan["python"] == "`3.13`"
    assert scan["runner"] == "`ubuntu-24.04-arm`: image 24.04, Linux arm64"
    assert scan["installs"] == "`syft`"
    assert scan["betterleaks"] == "yes"


def test_a_workflow_call_workflow_with_no_row_fails_totality(tmp_path):
    m, md = collector_module(), model()
    extra = scan_workflow()
    build(m, plant(tmp_path / "control"))

    with pytest.raises(md.ModelError, match="ash-extra-call"):
        build(m, plant(tmp_path / "plant", {EXTRA: extra}))


def test_an_internal_workflow_is_declared_with_a_cited_reason_and_has_no_row(tmp_path):
    m = collector_module()
    reason = m.Cited(
        "called by this repository's release workflow",
        EXTRA,
        "workflow_call",
    )

    _systems, workflows, _recipes = build(
        m,
        plant(tmp_path, {EXTRA: scan_workflow()}),
        internal={"ash-extra-call": reason},
    )

    assert {row.key for row in workflows.rows} == {
        "run-ash-security-scan",
        "upload-ash-sarif",
    }


def test_an_internal_declaration_for_a_workflow_that_is_no_longer_reusable_fails(
    tmp_path,
):
    m, md = collector_module(), model()
    reason = m.Cited("called by the release workflow", EXTRA, "name:")
    internal = {"ash-extra-call": reason}

    with pytest.raises(md.ModelError, match="ash-extra-call"):
        build(m, plant(tmp_path, {EXTRA: PLAIN_WORKFLOW}), internal=internal)


def test_a_registered_workflow_that_holds_no_workflow_call_fails(tmp_path):
    m, md = collector_module(), model()

    with pytest.raises(md.ModelError, match="upload-ash-sarif"):
        build(m, plant(tmp_path, {SARIF: PLAIN_WORKFLOW}))


def container_cell(m, tmp_path, caller=None, others=None):
    """The scan workflow's container cell with ``caller`` (or no caller) at CALLER and
    the workflow files in ``others`` beside it."""
    files = {} if caller is None else {CALLER: caller}
    files.update(others or {})
    _s, workflows, _r = build(m, plant(tmp_path, files))
    return cells_of(workflows, "run-ash-security-scan")["container"]


def test_container_mode_reads_declared_not_tested_until_a_caller_passes_it(tmp_path):
    m = collector_module()
    other_input = caller_workflow(given="      runner: ubuntu-24.04-arm\n")
    guard = "    if: github.event_name != 'merge_group'\n"
    guarded = caller_workflow(condition=guard)

    none = container_cell(m, tmp_path / "a", None)
    local = container_cell(m, tmp_path / "b", other_input)
    container = container_cell(m, tmp_path / "c", caller_workflow())
    conditional = container_cell(m, tmp_path / "d", guarded)

    assert none == "declared, not tested"
    assert local == "declared, not tested"
    assert container == "tested on pull_request"
    assert conditional == "not measured"
    _s, workflows, _r = build(m, plant(tmp_path / "e"))
    assert cells_of(workflows, "upload-ash-sarif")["container"] == "not declared"


def test_a_container_caller_counts_only_on_the_pull_request_trigger(tmp_path):
    m = collector_module()
    on_pr = container_cell(m, tmp_path / "a", caller_workflow())
    filtered = caller_workflow(on_block=ON_FILTERED_PULL_REQUEST)
    on_dispatch = caller_workflow(on_block=ON_DISPATCH)
    on_push = caller_workflow(on_block=ON_PUSH)

    assert on_pr == "tested on pull_request"
    assert container_cell(m, tmp_path / "b", filtered) == (
        "tested on pull_request, path-filtered"
    )
    # a caller that runs on no pull request is no test of a pull request
    assert container_cell(m, tmp_path / "c", on_dispatch) == "declared, not tested"
    assert container_cell(m, tmp_path / "d", on_push) == "declared, not tested"


def test_the_container_cell_is_path_filtered_only_when_every_caller_is(tmp_path):
    m = collector_module()
    filtered = caller_workflow(on_block=ON_FILTERED_PULL_REQUEST)
    plain = caller_workflow()

    both_filtered = container_cell(m, tmp_path / "a", filtered, {CALLER_PR: filtered})
    mixed = container_cell(m, tmp_path / "b", filtered, {CALLER_PR: plain})

    assert both_filtered == "tested on pull_request, path-filtered"
    assert mixed == "tested on pull_request"


def test_a_counting_caller_beats_a_conditional_one_and_a_conditional_one_beats_none(
    tmp_path,
):
    m = collector_module()
    guarded = caller_workflow(condition="    if: github.event_name == 'push'\n")
    on_push = caller_workflow(on_block=ON_PUSH)

    counted = container_cell(m, tmp_path / "a", caller_workflow(), {CALLER_PR: guarded})
    unread = container_cell(m, tmp_path / "b", on_push, {CALLER_PR: guarded})

    assert counted == "tested on pull_request"
    assert unread == "not measured"


def test_the_container_note_says_a_caller_passes_it_on_a_pull_request(tmp_path):
    m = collector_module()
    files = {CALLER: caller_workflow()}

    _s, workflows, _r = build(m, plant(tmp_path, files))

    (note,) = [n for n in workflows.notes if n.startswith("`tested on <event>`")]
    assert re.search(r"pull[ _]request", note), note


def test_the_workflow_without_a_scan_says_so_in_every_scanner_cell(tmp_path):
    m = collector_module()
    _systems, workflows, _recipes = build(m, plant(tmp_path))

    upload = cells_of(workflows, "upload-ash-sarif")

    assert upload["mode"] == "no mode input"
    assert upload["python"] == "no Python input"
    assert upload["scanner_set"] == "runs no scan"
    assert upload["builtin"] == "runs no scan"
    assert upload["alpha"] == "runs no scan"
    assert upload["installs"] == "none"
    assert upload["betterleaks"] == "not declared"


def test_the_scan_workflow_scanner_cells_come_from_the_install_routes(tmp_path):
    m = collector_module()
    facts = {"reusable-workflows/run-ash-security-scan": (runtime_fact(m),)}
    _systems, workflows, _recipes = build(m, plant(tmp_path), facts=facts)

    scan = cells_of(workflows, "run-ash-security-scan")

    # The fixture installs three tools, so the rest are named missing and the count says
    # so. The uv-run scanners need no install input, and the cited sentence supplies the
    # Node.js and npm of the runner.
    assert re.fullmatch(r"\d+ of \d+ built-in", scan["scanner_set"])
    assert "`bandit`" in scan["builtin"] and "`bandit` (missing" not in scan["builtin"]
    assert "`syft` (missing: needs syft)" in scan["builtin"]
    assert "`gitleaks` (missing" not in scan["builtin"]
    assert "`npm-audit` (missing" not in scan["builtin"]
    assert "`cfn-nag` (missing" not in scan["builtin"]


SCAN_KEY = "run-ash-security-scan"


def scan_cells(m, tmp_path, workflow, **override):
    """The scan workflow's row of the reusable workflows matrix, for ``workflow``."""
    _s, workflows, _r = build(m, plant(tmp_path, {SCAN: workflow}), **override)
    return cells_of(workflows, SCAN_KEY)


def test_a_workflows_default_mode_decides_its_mode_cell_and_its_scanner_set(tmp_path):
    m = collector_module()

    local = scan_cells(m, tmp_path / "local", scan_workflow())
    precommit = scan_cells(m, tmp_path / "precommit", scan_workflow(mode="precommit"))

    assert local["mode"] == "`local`"
    assert "outside the precommit set" not in local["builtin"]
    assert precommit["mode"] == "`precommit`"
    assert "outside the precommit set" in precommit["builtin"]


def test_a_workflow_whose_mode_defaults_to_container_is_refused(tmp_path):
    m, md = collector_module(), model()
    scan_cells(m, tmp_path / "control", scan_workflow(mode="local"))

    with pytest.raises(md.ModelError, match="container mode"):
        scan_cells(m, tmp_path / "plant", scan_workflow(mode="container"))


def test_the_extras_of_the_workflows_uvx_source_decide_whether_cdk_nag_is_missing(
    tmp_path,
):
    m = collector_module()
    facts = {f"reusable-workflows/{SCAN_KEY}": (runtime_fact(m),)}
    bare = scan_workflow(uvx="automated-security-helper")

    control = scan_cells(m, tmp_path / "control", scan_workflow(), facts=facts)
    plain = scan_cells(m, tmp_path / "plant", bare, facts=facts)

    assert "`cdk-nag` (missing" not in control["builtin"]
    assert "`cdk-nag` (missing: needs the cdk extra)" in plain["builtin"]


def test_the_cited_runtime_fact_is_what_gives_the_workflow_node_and_npm(tmp_path):
    m = collector_module()
    facts = {f"reusable-workflows/{SCAN_KEY}": (runtime_fact(m),)}

    without = scan_cells(m, tmp_path / "without", scan_workflow())
    stated = scan_cells(m, tmp_path / "with", scan_workflow(), facts=facts)

    assert "`npm-audit` (missing" in without["builtin"]
    assert "`npm-audit` (missing" not in stated["builtin"]


def test_the_input_the_ruby_step_reads_decides_whether_cfn_nag_has_ruby(tmp_path):
    m = collector_module()
    # install-cfn-nag is true in both, so the tool is installed; the Ruby step is
    # guarded by install-grype (true) in the control and by install-syft (false) here.
    on = scan_workflow(ruby_if="inputs.install-grype")
    off = scan_workflow(ruby_if="inputs.install-syft")

    with_ruby = scan_cells(m, tmp_path / "on", on)
    without_ruby = scan_cells(m, tmp_path / "off", off)

    assert "`cfn-nag` (missing" not in with_ruby["builtin"]
    assert "`cfn-nag` (missing: needs ruby)" in without_ruby["builtin"]


@pytest.mark.parametrize(
    "condition",
    [
        None,
        "inputs.install-grype",
        "${{ inputs.install-grype }}",
        "inputs.install-grype == true",
        "${{ inputs.install-grype == true }}",
    ],
)
def test_a_setup_ruby_condition_the_reader_can_evaluate_sets_ruby_up(
    tmp_path, condition
):
    m = collector_module()

    cells = scan_cells(m, tmp_path, scan_workflow(ruby_if=condition))

    assert "`cfn-nag` (missing" not in cells["builtin"]


@pytest.mark.parametrize(
    "condition",
    [
        "inputs.install-syft == true",
        "${{ inputs.install-syft == true }}",
    ],
)
def test_a_setup_ruby_equality_condition_is_evaluated_against_the_default(
    tmp_path, condition
):
    m = collector_module()

    cells = scan_cells(m, tmp_path, scan_workflow(ruby_if=condition))

    # install-syft defaults to false, so the step does not run and ruby is missing
    assert "`cfn-nag` (missing: needs ruby)" in cells["builtin"]


@pytest.mark.parametrize(
    "condition",
    ["github.event_name == 'push'", "inputs.install-grype && github.actor != 'bot'"],
)
def test_a_setup_ruby_condition_the_reader_cannot_evaluate_is_refused(
    tmp_path, condition
):
    m, md = collector_module(), model()
    scan_cells(m, tmp_path / "control", scan_workflow())

    with pytest.raises(md.ModelError) as refused:
        scan_cells(m, tmp_path / "plant", scan_workflow(ruby_if=condition))

    assert "setup-ruby" in str(refused.value)
    assert "github.event_name" in str(refused.value) or "github.actor" in str(
        refused.value
    )


@pytest.mark.parametrize(
    ("kind", "default", "condition"),
    [
        # a boolean input compared with true reads its default
        ("boolean", "true", "inputs.set-up-ruby == true"),
        ("boolean", "true", "${{ inputs.set-up-ruby == true }}"),
        # a string input compared with 'true' reads its default, case ignored
        ("string", "'true'", "inputs.set-up-ruby == 'true'"),
        ("string", "'True'", "${{ inputs.set-up-ruby == 'true' }}"),
        # bare, a string input holds when it is not empty, the string false included
        ("string", "'false'", "inputs.set-up-ruby"),
        # the control: a step with no condition runs
        ("string", "''", None),
    ],
)
def test_a_setup_ruby_condition_that_holds_for_its_inputs_type_sets_ruby_up(
    tmp_path, kind, default, condition
):
    m = collector_module()
    extra = (("set-up-ruby", kind, default),)
    workflow = scan_workflow(ruby_if=condition, extra_inputs=extra)

    cells = scan_cells(m, tmp_path, workflow)

    assert "`cfn-nag` (missing" not in cells["builtin"]


@pytest.mark.parametrize(
    ("kind", "default", "condition"),
    [
        # a boolean input compared with true reads its default
        ("boolean", "false", "inputs.set-up-ruby == true"),
        # GitHub compares values of two types as numbers, so a boolean input never
        # equals the string 'true' (1 against NaN), whatever its default
        ("boolean", "true", "inputs.set-up-ruby == 'true'"),
        ("boolean", "true", "${{ inputs.set-up-ruby == 'true' }}"),
        # and a string input never equals the boolean true (NaN against 1)
        ("string", "'true'", "inputs.set-up-ruby == true"),
        ("string", "'true'", "${{ inputs.set-up-ruby == true }}"),
        # a string input compared with 'true' reads its default
        ("string", "'false'", "inputs.set-up-ruby == 'true'"),
        # bare, an empty string input does not hold
        ("string", "''", "inputs.set-up-ruby"),
    ],
)
def test_a_setup_ruby_condition_that_fails_for_its_inputs_type_leaves_ruby_missing(
    tmp_path, kind, default, condition
):
    m = collector_module()
    extra = (("set-up-ruby", kind, default),)
    workflow = scan_workflow(ruby_if=condition, extra_inputs=extra)

    cells = scan_cells(m, tmp_path, workflow)

    assert "`cfn-nag` (missing: needs ruby)" in cells["builtin"]


@pytest.mark.parametrize(
    ("extra", "condition"),
    [
        # a number input, which GitHub compares as a number
        ((("set-up-ruby", "number", "1"),), "inputs.set-up-ruby"),
        ((("set-up-ruby", "number", "1"),), "inputs.set-up-ruby == true"),
        # an input that names no type, and an input the workflow does not declare
        ((("set-up-ruby", None, "true"),), "inputs.set-up-ruby == true"),
        ((), "inputs.set-up-ruby"),
        # the controls: another literal, and another comparison of a string input
        ((("set-up-ruby", "boolean", "true"),), "inputs.set-up-ruby == false"),
        ((("set-up-ruby", "string", "'true'"),), "inputs.set-up-ruby != 'false'"),
    ],
)
def test_a_setup_ruby_condition_on_an_input_it_cannot_compare_is_refused(
    tmp_path, extra, condition
):
    m, md = collector_module(), model()
    scan_cells(m, tmp_path / "control", scan_workflow())
    workflow = scan_workflow(ruby_if=condition, extra_inputs=extra)

    with pytest.raises(md.ModelError) as refused:
        scan_cells(m, tmp_path / "plant", workflow)

    assert "setup-ruby" in str(refused.value) and condition in str(refused.value)


def write_workflows(root, files):
    for name, text in files.items():
        path = root / ".github" / "workflows" / f"{name}.yml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def minimal_workflow(on_text):
    return (
        f"name: W\n{on_text}"
        "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
    )


def test_the_workflow_scan_finds_workflow_call_in_every_yaml_form_of_the_trigger(
    tmp_path,
):
    m = collector_module()
    ci = _script("_ci_matrix")
    triggers = {
        "w-map": minimal_workflow("on:\n  workflow_call:\n    inputs: {}\n"),
        "w-scalar": minimal_workflow("on: workflow_call\n"),
        "w-flow": minimal_workflow("on: [push, workflow_call]\n"),
        "w-block": minimal_workflow("on:\n  - push\n  - workflow_call\n"),
    }
    not_triggers = {
        "w-comment-line": minimal_workflow("on:\n  push:\n  # workflow_call: later\n"),
        "w-comment-tail": minimal_workflow("on: push  # workflow_call later\n"),
        "w-step-text": minimal_workflow("on: push\n").replace(
            "echo hi", "echo workflow_call"
        ),
        "w-internal": minimal_workflow("on: workflow_call\n"),
    }
    write_workflows(tmp_path, {**triggers, **not_triggers})
    reason = m.Cited("called by the release workflow", RUNNERS, "workflow_call")

    found = m.workflow_call_names(tmp_path, {"w-internal": reason})

    assert set(found) == set(triggers)
    # the matrix reader's parse of the same files agrees about every one but the
    # internal workflow, which the scan leaves out on purpose
    parsed = {
        stem
        for stem in {**triggers, **not_triggers}
        if "workflow_call"
        in ci.triggers(ci.load_workflow(tmp_path / ".github/workflows" / f"{stem}.yml"))
    }
    assert parsed == set(triggers) | {"w-internal"}


# ---------------------------------------------------------------------------
# CI recipes
# ---------------------------------------------------------------------------


def test_a_fixture_page_whose_gitlab_block_names_python_3_13_changes_the_cell(
    tmp_path,
):
    m = collector_module()
    _s, _w, base = build(m, plant(tmp_path / "a"))
    page = gitlab_page(image="python:3.13")
    _s, _w, changed = build(m, plant(tmp_path / "b", {GITLAB: page}))

    before, after = cells_of(base, "gitlab-ci"), cells_of(changed, "gitlab-ci")

    assert before["runs_on"] == "`python:3.12`" and before["python"] == "`3.12`"
    assert after["runs_on"] == "`python:3.13`" and after["python"] == "`3.13`"


def test_the_recipe_reads_its_extras_and_tools_from_the_block(tmp_path):
    m = collector_module()
    _s, _w, recipes = build(m, plant(tmp_path))

    cells = cells_of(recipes, "gitlab-ci")

    assert cells["extras"] == "`cdk`"
    assert cells["tools"] == ", ".join(f"`{tool}`" for tool in TOOLS)
    assert cells["scanner_set"] == "all built-in"
    assert cells["tested"] == "tested on pull_request in Docs CI Runners, path-filtered"


def test_a_tool_removed_from_a_recipe_reads_n_minus_one_of_n_naming_it(tmp_path):
    m = collector_module()
    short = tuple(tool for tool in TOOLS if tool != "gitleaks")
    _s, _w, recipes = build(m, plant(tmp_path, {GITLAB: gitlab_page(tools=short)}))

    cells = cells_of(recipes, "gitlab-ci")

    found = re.fullmatch(r"(\d+) of (\d+) built-in", cells["scanner_set"])
    assert found, cells["scanner_set"]
    assert int(found.group(1)) == int(found.group(2)) - 1
    assert "`gitleaks` (missing: needs gitleaks)" in cells["builtin"]
    assert "`gitleaks`" not in cells["tools"]


def test_removing_a_runtime_package_names_what_each_scanner_then_needs(tmp_path):
    m = collector_module()
    no_ruby = gitlab_page(apt="nodejs npm libyaml-dev")
    no_node = gitlab_page(apt="ruby ruby-dev libyaml-dev")

    _s, _w, ruby_less = build(m, plant(tmp_path / "a", {GITLAB: no_ruby}))
    _s, _w, node_less = build(m, plant(tmp_path / "b", {GITLAB: no_node}))

    without_ruby = cells_of(ruby_less, "gitlab-ci")["builtin"]
    without_node = cells_of(node_less, "gitlab-ci")["builtin"]
    assert "`cfn-nag` (missing: needs ruby)" in without_ruby
    assert "`npm-audit` (missing: needs node, npm)" in without_node


def test_a_recipe_without_the_cdk_extra_misses_cdk_nag(tmp_path):
    m = collector_module()
    page = gitlab_page(spec="automated-security-helper")

    _s, _w, recipes = build(m, plant(tmp_path, {GITLAB: page}))
    cells = cells_of(recipes, "gitlab-ci")

    assert cells["extras"] == "none"
    assert "`cdk-nag` (missing: needs the cdk extra)" in cells["builtin"]


def test_azure_pipelines_reads_its_agent_its_python_and_its_ruby_package(tmp_path):
    m = collector_module()
    _s, _w, recipes = build(m, plant(tmp_path))

    cells = cells_of(recipes, "azure-pipelines")

    assert cells["runs_on"] == "`ubuntu-latest` (Microsoft-hosted agent)"
    assert cells["python"] == "`3.12`"
    assert cells["tested"] == "not tested"
    assert cells["extras"] == "`cdk`"
    assert cells["tools"] == ", ".join(f"`{tool}`" for tool in TOOLS)
    assert "`cfn-nag` (missing" not in cells["builtin"]


def test_removing_the_ruby_package_from_the_azure_recipe_makes_cfn_nag_missing(
    tmp_path,
):
    m = collector_module()
    no_ruby = azure_page(apt="libyaml-dev")

    _s, _w, control = build(m, plant(tmp_path / "control"))
    _s, _w, planted = build(m, plant(tmp_path / "plant", {OTHER: no_ruby}))

    assert "`cfn-nag` (missing" not in cells_of(control, "azure-pipelines")["builtin"]
    missing = "`cfn-nag` (missing: needs ruby)"
    assert missing in cells_of(planted, "azure-pipelines")["builtin"]


def test_the_workflow_name_and_the_path_filter_come_from_the_runners_workflow(
    tmp_path,
):
    m = collector_module()
    renamed = runners_workflow(name="Planted Runners")
    unfiltered = runners_workflow(paths=False)

    base, _w, base_recipes = build(m, plant(tmp_path / "base"))
    named, _w, named_recipes = build(m, plant(tmp_path / "named", {RUNNERS: renamed}))
    plain, _w, plain_recipes = build(
        m, plant(tmp_path / "plain", {RUNNERS: unfiltered})
    )

    tested = "tested on pull_request in "
    filtered = ", path-filtered"
    assert cells_of(base, "gitlab-ci")["tested"] == f"{tested}Docs CI Runners{filtered}"
    named_cell = cells_of(named, "gitlab-ci")["tested"]
    assert named_cell == f"{tested}Planted Runners{filtered}"
    assert cells_of(plain, "gitlab-ci")["tested"] == f"{tested}Docs CI Runners"
    assert cells_of(base_recipes, "gitlab-ci")["tested"].endswith(filtered)
    assert cells_of(named_recipes, "gitlab-ci")["tested"].startswith(
        f"{tested}Planted Runners"
    )
    assert cells_of(plain_recipes, "gitlab-ci")["tested"] == f"{tested}Docs CI Runners"


def test_a_changed_azure_vm_image_and_python_change_the_cells(tmp_path):
    m = collector_module()
    page = azure_page(vm_image="ubuntu-24.04", python="3.11")

    _s, _w, recipes = build(m, plant(tmp_path, {OTHER: page}))
    cells = cells_of(recipes, "azure-pipelines")

    assert cells["runs_on"] == "`ubuntu-24.04` (Microsoft-hosted agent)"
    assert cells["python"] == "`3.11`"


def test_a_fragment_is_not_the_recipe_the_first_complete_pipeline_is(tmp_path):
    m = collector_module()
    fragment = (
        "<!-- doctest: config kind=gitlab-ci extends=.gitlab-ci.yml -->\n"
        "```yaml\nash-scan:\n  image: python:3.9\n```\n\n"
    )

    _s, _w, recipes = build(m, plant(tmp_path, {GITLAB: gitlab_page(before=fragment)}))

    assert cells_of(recipes, "gitlab-ci")["runs_on"] == "`python:3.12`"


def test_a_kind_whose_page_shows_no_complete_pipeline_has_no_recipe_row(tmp_path):
    m = collector_module()
    bare = "# Run ASH in GitLab CI\n\nNo pipeline yet.\n"

    _s, _w, control = build(m, plant(tmp_path / "control"))
    _s, _w, recipes = build(m, plant(tmp_path / "plant", {GITLAB: bare}))

    assert {row.key for row in control.rows} == {"gitlab-ci", "azure-pipelines"}
    assert {row.key for row in recipes.rows} == {"azure-pipelines"}


def test_a_no_recipe_kind_has_no_row_though_its_page_shows_a_complete_pipeline(
    tmp_path,
):
    m, md = collector_module(), model()
    root = plant(tmp_path, {GITHUB: guide_page(extra=github_block())})

    _s, _w, recipes = build(m, root, **github_actions_args(m))

    assert {row.key for row in recipes.rows} == {"gitlab-ci", "azure-pipelines"}
    # the control: unlisted, the pipeline would be a recipe, and it is no recipe (it
    # runs no ash scan with a --mode), so the build refuses it
    with pytest.raises(md.ModelError, match=r"--mode|command parser"):
        build(m, root, **github_actions_args(m, listed=False))


def test_a_no_recipe_kind_whose_page_shows_no_complete_pipeline_is_refused(tmp_path):
    m, md = collector_module(), model()
    args = github_actions_args(m)
    shown = plant(tmp_path / "control", {GITHUB: guide_page(extra=github_block())})
    build(m, shown, **args)  # the control: the page shows a complete pipeline

    with pytest.raises(md.ModelError) as refused:
        build(m, plant(tmp_path / "plant"), **args)

    text = str(refused.value)
    for word in ("github-actions", "NO_RECIPE", "complete pipeline"):
        assert word in text, text


def test_a_no_recipe_entry_for_a_name_that_is_no_display_kind_is_refused(tmp_path):
    m, md = collector_module(), model()
    root = plant(tmp_path)
    reason = m.Cited("a reason", GITLAB, "Run ASH in GitLab CI")
    _s, _w, recipes = build(m, root, no_recipe={"gitlab-ci": reason})
    assert {row.key for row in recipes.rows} == {"azure-pipelines"}  # the control

    with pytest.raises(md.ModelError) as refused:
        build(m, root, no_recipe={"ghost-ci": reason})

    assert "ghost-ci" in str(refused.value) and "NO_RECIPE" in str(refused.value)


def test_a_no_recipe_reason_whose_needle_is_gone_fails_naming_its_key(tmp_path):
    m, md = collector_module(), model()
    args = github_actions_args(m)
    files = {GITHUB: guide_page(extra=github_block())}
    build(m, plant(tmp_path / "control", files), **args)
    stale = m.Cited(
        "the pipelines it shows call the reusable workflows",
        GITHUB,
        "this sentence is not on the page",
    )

    with pytest.raises(md.ModelError, match="no-recipe/github-actions"):
        build(
            m,
            plant(tmp_path / "plant", files),
            **{**args, "no_recipe": {"github-actions": stale}},
        )


@pytest.mark.parametrize(
    "scan",
    [
        "ash scan --mode container --no-progress",
        "ash scan --mode=container --no-progress",
    ],
)
def test_a_recipe_that_scans_in_container_mode_is_refused(tmp_path, scan):
    m, md = collector_module(), model()
    build(m, plant(tmp_path / "control"))  # --mode local passes
    page = gitlab_page(scans=(scan,))

    with pytest.raises(md.ModelError, match="container mode"):
        build(m, plant(tmp_path / "plant", {GITLAB: page}))


def test_a_recipe_whose_scan_names_no_mode_is_refused_naming_the_flag(tmp_path):
    m, md = collector_module(), model()
    build(m, plant(tmp_path / "control"))
    page = gitlab_page(scans=(scan_line(mode=None),))

    with pytest.raises(md.ModelError, match="--mode"):
        build(m, plant(tmp_path / "plant", {GITLAB: page}))


def test_two_scans_with_different_modes_are_refused_and_with_one_mode_are_read(
    tmp_path,
):
    m, md = collector_module(), model()
    same = gitlab_page(scans=(scan_line("local"), scan_line("local")))
    build(m, plant(tmp_path / "control", {GITLAB: same}))
    differ = gitlab_page(scans=(scan_line("local"), scan_line("precommit")))

    with pytest.raises(md.ModelError, match="more than one --mode"):
        build(m, plant(tmp_path / "plant", {GITLAB: differ}))


def test_the_mode_a_recipe_scans_in_decides_its_scanner_set(tmp_path):
    m = collector_module()
    precommit = gitlab_page(scans=(scan_line("precommit"),))

    _s, _w, local = build(m, plant(tmp_path / "local"))
    _s, _w, planted = build(m, plant(tmp_path / "plant", {GITLAB: precommit}))

    assert cells_of(local, "gitlab-ci")["scanner_set"] == "all built-in"
    cells = cells_of(planted, "gitlab-ci")
    assert cells["scanner_set"] != "all built-in"
    assert "missing: outside the precommit set" in cells["builtin"]


def test_an_azure_recipe_on_a_windows_agent_is_read_for_windows(tmp_path):
    m = collector_module()
    windows = azure_page(vm_image="windows-latest")

    _s, _w, linux = build(m, plant(tmp_path / "linux"))
    _s, _w, planted = build(m, plant(tmp_path / "windows", {OTHER: windows}))

    on_linux = cells_of(linux, "azure-pipelines")
    on_windows = cells_of(planted, "azure-pipelines")
    assert on_windows["runs_on"] == "`windows-latest` (Microsoft-hosted agent)"
    assert (on_windows["scanner_set"], on_windows["builtin"]) != (
        on_linux["scanner_set"],
        on_linux["builtin"],
    )


def test_an_azure_recipe_on_an_image_the_label_table_lacks_is_refused(tmp_path):
    m, md = collector_module(), model()
    build(m, plant(tmp_path / "control"))
    page = azure_page(vm_image="no-such-image-1")

    with pytest.raises(md.ModelError, match="no-such-image-1"):
        build(m, plant(tmp_path / "plant", {OTHER: page}))


@pytest.mark.parametrize(
    "label", ["windows-2022", "Win", "macos-14", "osx", "darwin", "linux-arm64"]
)
def test_a_jenkins_agent_label_that_names_another_platform_is_refused(tmp_path, label):
    m, md = collector_module(), model()
    args = with_kind(m, fixture_args(m), "jenkinsfile", "Jenkins", JENKINS)
    build(m, plant(tmp_path / "control", {JENKINS: jenkins_page()}), **args)
    planted = plant(tmp_path / "plant", {JENKINS: jenkins_page(label=label)})

    with pytest.raises(md.ModelError, match="agent label"):
        build(m, planted, **args)


@pytest.mark.parametrize("label", ["linux", "swing-linux", "armada"])
def test_a_jenkins_agent_label_that_names_no_other_platform_is_read_as_linux(
    tmp_path, label
):
    m = collector_module()
    args = with_kind(m, fixture_args(m), "jenkinsfile", "Jenkins", JENKINS)

    _s, _w, recipes = build(
        m, plant(tmp_path, {JENKINS: jenkins_page(label=label)}), **args
    )

    assert cells_of(recipes, "jenkinsfile")["runs_on"] == f"agent label `{label}`"


@pytest.mark.parametrize("style", ["continued", "folded"])
def test_an_apt_install_over_two_lines_still_installs_its_runtimes(tmp_path, style):
    m = collector_module()
    short = gitlab_page(apt="libyaml-dev", apt_style=style)
    full = gitlab_page(apt_style=style)

    _s, _w, lacking = build(m, plant(tmp_path / "lacking", {GITLAB: short}))
    _s, _w, stated = build(m, plant(tmp_path / "stated", {GITLAB: full}))

    # the control: with the packages removed the runtimes are missing, so the reader
    # does read this form of the line
    missing = cells_of(lacking, "gitlab-ci")["builtin"]
    assert "`cfn-nag` (missing: needs ruby)" in missing
    assert cells_of(stated, "gitlab-ci")["scanner_set"] == "all built-in"


def test_a_runtime_versions_line_that_is_no_version_is_refused(tmp_path):
    m, md = collector_module(), model()
    args = with_kind(m, fixture_args(m), "buildspec", "AWS CodeBuild", CODEBUILD)
    build(m, plant(tmp_path / "control", {CODEBUILD: buildspec_page()}), **args)

    for number, version in enumerate(("latest", "22.x")):
        pinned = (("python", "3.12"), ("nodejs", version), ("ruby", "3.3"))
        files = {CODEBUILD: buildspec_page(versions=pinned)}
        with pytest.raises(md.ModelError, match="runtime-versions") as refused:
            build(m, plant(tmp_path / f"plant{number}", files), **args)
        assert f"nodejs: {version}" in str(refused.value)


@pytest.mark.parametrize(
    "key_line",
    [
        # the control: the bare key
        "runtime-versions:",
        "runtime-versions:  # the runtimes the scanners need",
        '"runtime-versions":',
        "'runtime-versions':",
    ],
)
def test_a_runtime_versions_key_quoted_or_commented_opens_its_block(tmp_path, key_line):
    m = collector_module()
    args = with_kind(m, fixture_args(m), "buildspec", "AWS CodeBuild", CODEBUILD)
    page = buildspec_page(key_line=key_line)

    _s, _w, recipes = build(m, plant(tmp_path, {CODEBUILD: page}), **args)

    cells = cells_of(recipes, "buildspec")
    assert cells["runs_on"] == "runtime-versions python 3.12, nodejs 22, ruby 3.3"
    assert cells["python"] == "`3.12`"


def test_a_one_line_flow_map_of_runtime_versions_is_read_as_its_pairs(tmp_path):
    m = collector_module()
    args = with_kind(m, fixture_args(m), "buildspec", "AWS CodeBuild", CODEBUILD)
    flow = "runtime-versions: {python: 3.10, nodejs: 22, ruby: '3.3'}  # pinned"
    page = buildspec_page(versions=(), key_line=flow)

    _s, _w, recipes = build(m, plant(tmp_path, {CODEBUILD: page}), **args)

    # the versions as written: a YAML load reads an unquoted 3.10 as the number 3.1
    cells = cells_of(recipes, "buildspec")
    assert cells["runs_on"] == "runtime-versions python 3.10, nodejs 22, ruby 3.3"
    assert cells["python"] == "`3.10`"
    assert "`cfn-nag` (missing" not in cells["builtin"]


@pytest.mark.parametrize(
    "key_line",
    [
        # a flow map over two lines
        "runtime-versions: {python: 3.12,\n      nodejs: 22, ruby: 3.3}",
        # a pair whose version is no version, and an item that is no pair
        "runtime-versions: {python: 3.12, nodejs: latest}",
        "runtime-versions: {python: 3.12, nodejs}",
        # a value that is neither empty nor a flow map
        "runtime-versions: python",
        # the key in a form the reader does not open, a space before its colon
        "runtime-versions : {python: 3.12}",
    ],
)
def test_a_runtime_versions_line_the_reader_cannot_read_is_refused_quoting_it(
    tmp_path, key_line
):
    m, md = collector_module(), model()
    args = with_kind(m, fixture_args(m), "buildspec", "AWS CodeBuild", CODEBUILD)
    build(m, plant(tmp_path / "control", {CODEBUILD: buildspec_page()}), **args)
    page = buildspec_page(versions=(), key_line=key_line)

    with pytest.raises(md.ModelError, match="runtime-versions") as refused:
        build(m, plant(tmp_path / "plant", {CODEBUILD: page}), **args)

    assert key_line.splitlines()[0] in str(refused.value)


@pytest.mark.parametrize("key_line", [None, "# runtime-versions: the image's own"])
def test_a_buildspec_with_no_runtime_versions_key_names_no_runtime_versions(
    tmp_path, key_line
):
    m = collector_module()
    args = with_kind(m, fixture_args(m), "buildspec", "AWS CodeBuild", CODEBUILD)
    page = buildspec_page(versions=(), key_line=key_line)

    _s, _w, recipes = build(m, plant(tmp_path, {CODEBUILD: page}), **args)

    cells = cells_of(recipes, "buildspec")
    assert (cells["runs_on"], cells["python"]) == ("not declared", "not declared")


@pytest.mark.parametrize("version", ["3.x", ">=3.9", "3.12.x"])
def test_an_azure_version_spec_that_is_no_version_is_refused(tmp_path, version):
    m, md = collector_module(), model()
    build(m, plant(tmp_path / "control"))
    page = azure_page(python=version, quote="'")

    with pytest.raises(md.ModelError, match="versionSpec") as refused:
        build(m, plant(tmp_path / "plant", {OTHER: page}))

    assert version in str(refused.value)


@pytest.mark.parametrize(
    "other", [("UseRubyVersion@0", "'3.3'"), ("NodeTool@0", "'20'")]
)
def test_the_python_cell_is_the_use_python_version_tasks_version_spec_alone(
    tmp_path, other
):
    m = collector_module()
    page = azure_page(other_task=other)

    _s, _w, recipes = build(m, plant(tmp_path, {OTHER: page}))

    # the other task names its Ruby or Node.js in digits and dots, so a reader of every
    # versionSpec of the block would publish it beside the Python of UsePythonVersion
    assert cells_of(recipes, "azure-pipelines")["python"] == "`3.12`"


@pytest.mark.parametrize(
    "other", [("UseRubyVersion@0", "'>= 2.4'"), ("NodeTool@0", "'20.x'")]
)
def test_a_version_spec_of_another_azure_task_that_is_no_version_is_not_refused(
    tmp_path, other
):
    m = collector_module()
    page = azure_page(other_task=other)

    _s, _w, recipes = build(m, plant(tmp_path, {OTHER: page}))

    assert cells_of(recipes, "azure-pipelines")["python"] == "`3.12`"


def test_a_python_version_spec_that_is_no_version_is_refused_beside_another_task(
    tmp_path,
):
    m, md = collector_module(), model()
    other = ("UseRubyVersion@0", "'3.3'")
    build(m, plant(tmp_path / "control", {OTHER: azure_page(other_task=other)}))
    page = azure_page(python="3.x", quote="'", other_task=other)

    with pytest.raises(md.ModelError, match="versionSpec") as refused:
        build(m, plant(tmp_path / "plant", {OTHER: page}))

    assert "3.x" in str(refused.value)


def test_an_unquoted_azure_version_spec_is_read_as_written(tmp_path):
    m = collector_module()
    page = azure_page(python="3.10", quote="")

    _s, _w, recipes = build(m, plant(tmp_path, {OTHER: page}))

    # a YAML load reads an unquoted 3.10 as the number 3.1; the page wrote 3.10
    assert cells_of(recipes, "azure-pipelines")["python"] == "`3.10`"


def test_the_tools_of_a_block_are_refused_when_the_command_parser_reports_a_problem(
    tmp_path, monkeypatch
):
    m, md = collector_module(), model()
    checks = m._docs_checks()
    block = type("Block", (), {"fence_line": 12})()

    monkeypatch.setattr(checks, "block_invocations", lambda *a, **k: ([], []))
    assert m._tools_of(block, tmp_path) == ()  # the control: no problem, no refusal
    monkeypatch.setattr(
        checks, "block_invocations", lambda *a, **k: ([], ["a planted problem"])
    )

    with pytest.raises(md.ModelError, match="command parser") as refused:
        m._tools_of(block, tmp_path)

    assert "line 12" in str(refused.value) and "a planted problem" in str(refused.value)


def test_a_recipe_that_names_no_python_says_not_declared_unless_a_fact_states_it(
    tmp_path,
):
    m = collector_module()
    bare = gitlab_page(image="registry.example/ash-ci:latest")
    _s, _w, plain = build(m, plant(tmp_path / "a", {GITLAB: bare}))
    stated = m.Cited(
        "3.11 or later",
        GITLAB,
        "Python 3.11 or later",
        python="3.11 or later",
    )
    page = bare + "\nA runner with Python 3.11 or later.\n"
    _s, _w, cited = build(
        m,
        plant(tmp_path / "b", {GITLAB: page}),
        facts={"ci-recipes/gitlab-ci": (stated,)},
    )

    assert cells_of(plain, "gitlab-ci")["python"] == "not declared"
    assert cells_of(cited, "gitlab-ci")["python"] == "3.11 or later"
    assert cells_of(plain, "gitlab-ci")["runs_on"] == "`registry.example/ash-ci:latest`"


def test_a_cited_runtime_fact_supplies_what_the_block_does_not_install(tmp_path):
    m = collector_module()
    no_node = gitlab_page(apt="ruby ruby-dev libyaml-dev")
    fact = m.Cited(
        "the image carries Node.js and npm",
        GITLAB,
        "the image carries Node.js and npm",
        runtimes=frozenset({"node", "npm"}),
    )
    page = no_node + "\nthe image carries Node.js and npm\n"

    _s, _w, without = build(m, plant(tmp_path / "a", {GITLAB: no_node}))
    _s, _w, with_fact = build(
        m,
        plant(tmp_path / "b", {GITLAB: page}),
        facts={"ci-recipes/gitlab-ci": (fact,)},
    )

    assert "`npm-audit` (missing" in cells_of(without, "gitlab-ci")["builtin"]
    assert "`npm-audit` (missing" not in cells_of(with_fact, "gitlab-ci")["builtin"]


# ---------------------------------------------------------------------------
# Cited facts
# ---------------------------------------------------------------------------


def test_a_cited_fact_whose_needle_is_gone_fails_naming_its_row_key(tmp_path):
    m, md = collector_module(), model()
    fact = m.Cited("a limit", GITHUB, "this sentence is on the page")
    key = "reusable-workflows/run-ash-security-scan"
    facts = {key: (fact,)}
    present = guide_page(extra="this sentence is on the page\n")
    build(m, plant(tmp_path / "control", {GITHUB: present}), facts=facts)

    with pytest.raises(md.ModelError, match=key):
        build(m, plant(tmp_path / "plant"), facts=facts)


def test_a_cited_fact_is_matched_across_a_line_break_and_extra_spaces(tmp_path):
    m = collector_module()
    fact = m.Cited("a limit", GITHUB, "needs a  runner   with Node.js")
    facts = {"ci-systems/gitlab-ci": (fact,)}
    page = guide_page(extra="The job needs a\nrunner with\nNode.js here.\n")

    failures = m.check_cited(facts, plant(tmp_path, {GITHUB: page}))

    assert failures == []


def test_a_cited_fact_whose_file_is_gone_fails_naming_the_file(tmp_path):
    m, md = collector_module(), model()
    fact = m.Cited("a limit", "docs/content/nowhere.md", "anything")
    facts = {"ci-recipes/azure-pipelines": (fact,)}

    with pytest.raises(md.ModelError, match=r"docs/content/nowhere\.md"):
        build(m, plant(tmp_path), facts=facts)
    failures = m.check_cited(facts, tmp_path)
    assert len(failures) == 1 and "ci-recipes/azure-pipelines" in failures[0]


def test_every_failing_fact_is_reported_not_only_the_first(tmp_path):
    m = collector_module()
    facts = {
        "ci-systems/a": (m.Cited("x", GITHUB, "absent one"),),
        "ci-systems/b": (m.Cited("y", GITHUB, "absent two"),),
    }

    failures = m.check_cited(facts, plant(tmp_path))

    assert [f.split(":")[0] for f in failures] == ["ci-systems/a", "ci-systems/b"]


def test_a_fact_filed_under_a_row_that_does_not_exist_is_refused(tmp_path):
    m, md = collector_module(), model()
    fact = m.Cited("a limit", GITHUB, "the Node.js and npm")
    root = plant(tmp_path)
    build(m, root, facts={"ci-recipes/gitlab-ci": (fact,)})  # the control: a real row

    with pytest.raises(md.ModelError, match="ci-recipes/ghost-ci"):
        build(m, root, facts={"ci-recipes/ghost-ci": (fact,)})


# ---------------------------------------------------------------------------
# The runner labels and the recipe runtimes, pure parts
# ---------------------------------------------------------------------------


def test_a_latest_label_renders_as_githubs_current_image_with_its_os_and_cpu():
    m = collector_module()
    ci = _script("_ci_matrix")

    latest = m.runner_cell("ubuntu-latest", ci.runner_label("ubuntu-latest"))
    arm = m.runner_cell("ubuntu-24.04-arm", ci.runner_label("ubuntu-24.04-arm"))
    mac = m.runner_cell("macos-latest", ci.runner_label("macos-latest"))
    windows = m.runner_cell("windows-latest", ci.runner_label("windows-latest"))
    slim = m.runner_cell("ubuntu-slim", ci.runner_label("ubuntu-slim"))

    assert latest == "`ubuntu-latest`: GitHub's current image, Linux x86-64"
    assert arm == "`ubuntu-24.04-arm`: image 24.04, Linux arm64"
    assert mac == "`macos-latest`: GitHub's current image, macOS arm64"
    assert windows == "`windows-latest`: GitHub's current image, Windows x86-64"
    assert slim == "`ubuntu-slim`: image set by the label, Linux x86-64"


def test_a_display_row_whose_guide_page_is_gone_is_refused_naming_the_page(tmp_path):
    m, md = collector_module(), model()
    ghost = f"{CI_DIR}/ghost-ci.md"
    # A display kind of its own. The match is the sentence only the display row's own
    # check words (the guide page, then the kind), so a refusal that another reader of
    # the page raises, such as the recipe reader's, does not pass for it.
    args = with_kind(m, fixture_args(m), "ghost-ci", "Ghost CI", ghost)
    held = {ghost: "# Ghost CI\n\nNo pipeline here.\n"}
    build(m, plant(tmp_path / "control", held), **args)
    sentence = f"the guide page {ghost} of 'ghost-ci' does not exist"

    with pytest.raises(md.ModelError, match=re.escape(sentence)):
        build(m, plant(tmp_path / "plant"), **args)


# ---------------------------------------------------------------------------
# The second sources
# ---------------------------------------------------------------------------


def all_published(m):
    """A collector that treats every one of its matrices as published."""
    return m._DeployCiCollector(unpublished=frozenset())


def test_a_second_source_is_offered_for_every_matrix_not_declared_unpublished():
    m = collector_module()
    partly = m._DeployCiCollector(unpublished=frozenset({"reusable-workflows"}))
    nothing = m._DeployCiCollector(unpublished=frozenset(MATRIX_NAMES))

    assert [s.matrix for s in all_published(m).second_sources()] == list(MATRIX_NAMES)
    assert [s.matrix for s in partly.second_sources()] == ["ci-systems", "ci-recipes"]
    assert nothing.second_sources() == []
    # the real collector follows its constant, and no more
    offered = [source.matrix for source in m.COLLECTOR.second_sources()]
    assert offered == [name for name in MATRIX_NAMES if name not in m.UNPUBLISHED]


def test_unpublished_names_exactly_the_matrices_no_page_of_the_registry_renders():
    """The day a page renders one of these, this fails until the constant no longer
    lists it, so the second source starts comparing it instead of going quiet."""
    m = collector_module()
    page_sections = {
        name
        for spec in gen().load_destinations(SCRIPTS).pages
        for name in spec["sections"]
    }

    assert set(m.UNPUBLISHED) == set(MATRIX_NAMES) - page_sections


def second_source(m, matrix):
    """The one second source the collector offers for ``matrix`` once it is rendered."""
    (source,) = [s for s in all_published(m).second_sources() if s.matrix == matrix]
    return source


def test_the_ci_systems_second_source_is_the_registry_of_ci_kinds():
    m = collector_module()
    source = second_source(m, "ci-systems")

    assert set(source.names()) == set(m._docs_checks().CI_KINDS)
    assert source.header_cell == "CI system"


def test_the_workflows_second_source_is_a_text_scan_for_workflow_call():
    m = collector_module()
    source = second_source(m, "reusable-workflows")

    names = set(source.names())

    # the two published workflows are in, the internal one declared in the module is out
    assert {"run-ash-security-scan", "upload-ash-sarif"} <= names
    assert not names & set(m.INTERNAL_WORKFLOWS)
    assert source.header_cell == "Workflow"


def test_the_recipes_second_source_is_a_text_scan_of_the_ci_page_markers():
    m = collector_module()
    source = second_source(m, "ci-recipes")

    assert set(source.names()) == set(RECIPE_KINDS)
    assert source.header_cell == "Recipe"


def planted_source(m, matrix, root, **override):
    """The one second source for ``matrix``, reading the planted tree and registries."""
    args = fixture_args(m, **override)
    collector = m._DeployCiCollector(
        unpublished=frozenset(),
        registries=args["registries"],
        display=args["display"],
        internal=args["internal"],
        no_recipe=args["no_recipe"],
        root=root,
    )
    (source,) = [s for s in collector.second_sources() if s.matrix == matrix]
    return source


def test_the_ci_systems_second_source_reads_the_registry_it_is_given(tmp_path):
    m = collector_module()
    good = fixture_args(m)["registries"]
    planted = dataclasses.replace(good, kinds=good.kinds | {"planted-ci"})

    control = planted_source(m, "ci-systems", tmp_path)
    source = planted_source(m, "ci-systems", tmp_path, registries=planted)

    assert set(control.names()) == {"gitlab-ci", "azure-pipelines"}
    assert set(source.names()) == {"gitlab-ci", "azure-pipelines", "planted-ci"}


def test_the_workflows_second_source_reads_the_tree_it_is_given(tmp_path):
    m = collector_module()
    reason = m.Cited("called by the release workflow", EXTRA, "workflow_call")
    plain = plant(tmp_path / "plain")
    extra = plant(
        tmp_path / "extra", {EXTRA: scan_workflow(), CALLER: caller_workflow()}
    )
    published = {"run-ash-security-scan", "upload-ash-sarif"}

    def names(root, internal):
        source = planted_source(m, "reusable-workflows", root, internal=internal)
        return set(source.names())

    assert names(plain, {}) == published
    assert names(extra, {}) == published | {"ash-extra-call"}
    assert names(extra, {"ash-extra-call": reason}) == published


def test_the_recipes_second_source_reads_the_page_it_is_given(tmp_path):
    m = collector_module()
    markerless = "# Run ASH in GitLab CI\n\nNo pipeline yet.\n"

    def names(root):
        return set(planted_source(m, "ci-recipes", root).names())

    assert names(plant(tmp_path / "a")) == {"gitlab-ci", "azure-pipelines"}
    assert names(plant(tmp_path / "b", {GITLAB: markerless})) == {"azure-pipelines"}


def test_the_recipes_second_source_scans_every_kind_but_the_no_recipe_ones(tmp_path):
    m = collector_module()
    args = github_actions_args(m)
    root = plant(tmp_path, {GITHUB: guide_page(extra=github_block())})

    listed = m.recipe_marker_names(root, args["display"], args["no_recipe"])
    unlisted = m.recipe_marker_names(root, args["display"], {})

    assert set(listed) == {"gitlab-ci", "azure-pipelines"}
    assert set(unlisted) == {"gitlab-ci", "azure-pipelines", "github-actions"}


def test_the_second_sources_agree_with_the_real_tree_rendered_into_a_planted_page(
    tmp_path, real_matrices
):
    g, m = gen(), collector_module()
    registry = planted_registry(g, tuple(real_matrices))
    root = tmp_path / "tree"
    g.write_all(root, g.render_all(real_matrices, registry))

    failures = g.second_source_failures(
        root,
        gate().compare_inventories,
        collectors=[all_published(m)],
        destinations=registry,
    )

    assert failures == []


def planted_registry(g, sections):
    return g.Destinations(
        pages=(
            {
                "file": "docs/content/reference/support-matrix.md",
                "title": "Support matrix",
                "source": "the planted matrices",
                "intro": "How to read a cell.",
                "sections": tuple(sections),
            },
        ),
        blocks=(),
    )


def test_the_ci_systems_second_source_goes_red_when_the_page_lacks_a_kind(
    tmp_path, real_matrices
):
    g, m = gen(), collector_module()
    fixture = {x.name: x for x in build(m, plant(tmp_path / "fixture"))}
    # Only the ci-systems source is offered, so every failure below is the plant's and
    # none is a source whose matrix no page renders.
    only = m._DeployCiCollector(unpublished=frozenset(MATRIX_NAMES[1:]))
    (source,) = only.second_sources()
    registry = planted_registry(g, ("ci-systems",))

    def failures_of(matrices, where):
        root = tmp_path / where
        g.write_all(root, g.render_all(matrices, registry))
        return g.second_source_failures(
            root,
            gate().compare_inventories,
            collectors=[only],
            destinations=registry,
        )

    # the control: the real tree's page holds every kind the source reads
    assert failures_of(real_matrices, "control") == []
    # The fixture page holds two kinds; the registry the source reads holds eight.
    failures = failures_of(fixture, "plant")

    missing = sorted(set(m._docs_checks().CI_KINDS) - {"gitlab-ci", "azure-pipelines"})
    assert len(failures) == len(missing), failures
    for kind in missing:
        (named,) = [text for text in failures if f"'{kind}' (from " in text]
        assert named.startswith(source.label), named


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def test_the_real_matrices_render_through_the_generator_with_no_unread_command_text(
    real_matrices,
):
    g, md = gen(), model()
    registry = planted_registry(g, ("ci-systems", "reusable-workflows", "ci-recipes"))

    # The scanners collector registers no command spelling (ash_command( is called only
    # by scripts/_matrix_surfaces.py, which registers `ash mcp`, and by the generator's
    # own self-test, inside isolated_commands). An earlier test in this process can
    # leave `ash mcp` registered, so this one empties the set and shows the model
    # refuses what it was not told about, then renders with nothing read.
    # (The text ends at the spelling: a bare word after `ash scan` reads as a
    # subcommand nobody read, and is refused even once `ash scan` is registered.)
    with md.isolated_commands():
        with pytest.raises(md.ModelError, match="ash scan"):
            md.refuse_unread_commands("run ash scan.", "control")
        md.ash_command(("scan",), exists=lambda path: True)
        md.refuse_unread_commands("run ash scan.", "control")
        md.forget_commands()

        rendering = g.render_all(real_matrices, registry)
        page = rendering.pages["docs/content/reference/support-matrix.md"]
        md.refuse_unread_commands(page, "the rendered page")

    for heading in ("## CI systems", "## Reusable workflows", "## CI recipes"):
        assert heading in page
    assert not re.search(r"licen[cs]e|provenance", page, re.IGNORECASE)
    assert "| CI system |" in page and "| Workflow |" in page and "| Recipe |" in page


# ---------------------------------------------------------------------------
# The real tree
# ---------------------------------------------------------------------------


def test_the_real_tree_has_a_row_for_every_ci_kind_workflow_and_recipe(real_matrices):
    m = collector_module()
    checks = m._docs_checks()
    _evidence, pages, _census = census_of_the_real_tree(m)

    assert {row.key for row in real_matrices["ci-systems"].rows} == set(checks.CI_KINDS)
    assert {row.key for row in real_matrices["reusable-workflows"].rows} == {
        "run-ash-security-scan",
        "upload-ash-sarif",
    }
    # a recipe row for every kind that shows a complete pipeline and is not listed in
    # NO_RECIPE, which the docs checks' marker reader finds on each guide page
    expected = {
        kind
        for kind, system in m.CI_SYSTEMS.items()
        if kind not in m.NO_RECIPE
        and first_complete_block(checks, pages[system.guide], kind) is not None
    }
    assert {row.key for row in real_matrices["ci-recipes"].rows} == expected
    assert set(m.NO_RECIPE) <= set(checks.CI_KINDS)
    assert "ash-repo-docs" in m.INTERNAL_WORKFLOWS


def test_the_real_docs_runner_workflow_is_read_with_the_legs_it_names():
    m = collector_module()

    evidence = m.read_runner_evidence(REPO_ROOT)

    # whatever condition the real legs job carries, the reader accepts it or the real
    # tree would not build, and what it reads is a pull request check with legs
    assert evidence.event == "pull_request"
    assert evidence.legs
    for runner, page in sorted(evidence.legs):
        assert runner and (REPO_ROOT / page).is_file(), (runner, page)


def test_the_real_ci_systems_follow_the_registries_and_the_docs_runner_legs(
    real_matrices,
):
    m = collector_module()
    checks = m._docs_checks()
    systems = real_matrices["ci-systems"]
    evidence, _pages, census = census_of_the_real_tree(m)
    note = (
        f"The {evidence.workflow} workflow is path-filtered, so a pull request that "
        "changes none of the paths it lists does not run it."
    )

    for kind in sorted(checks.CI_KINDS):
        runners = checks.CI_RUNNERS.get(kind, ())
        events = checks.CI_EVENTS.get(kind, ())
        cells = cells_of(systems, kind)
        assert cells["runner"] == (", ".join(f"`{r}`" for r in runners) or "none")
        assert cells["events"] == (", ".join(f"`{e}`" for e in events) or "none")
        run_legs = {
            leg
            for leg, entries in census.legs.items()
            if any(entry.kind == kind for entry in entries)
        }
        unrun = any(entry.kind == kind for entry in census.runner_none)
        if not runners:
            expected = ("static checks only", "not tested")
        elif run_legs:
            tested = expected_tested_cell(evidence, runners, run_legs)
            expected = ("run by its local runner", tested)
        elif unrun:
            expected = ("static checks only", NOT_RUN)
        else:
            tested = expected_tested_cell(evidence, runners, set())
            expected = ("static checks only", tested)
        assert (cells["docs_examples"], cells["tested"]) == expected, kind
    assert (note in systems.notes) == evidence.path_filtered


def test_the_real_nx_row_is_run_by_the_nx_leg_and_tested_on_pull_requests(
    real_matrices,
):
    m = collector_module()
    checks = m._docs_checks()
    evidence, _pages, census = census_of_the_real_tree(m)
    systems = real_matrices["ci-systems"]

    cells = cells_of(systems, "nx")
    (row,) = [candidate for candidate in systems.rows if candidate.key == "nx"]

    assert (row.page, row.anchor) == (NX, "nx")
    assert (cells["label"], cells["runner"]) == ("Nx", "`nx`")
    assert checks.CI_RUNNERS.get("nx") == ("nx",)
    # the workflow has the leg for the page, and the census runs an Nx pipeline on it
    assert ("nx", NX) in evidence.legs
    assert any(entry.kind == "nx" for entry in census.legs.get(("nx", NX), ()))
    assert cells["docs_examples"] == "run by its local runner"
    assert cells["tested"] == expected_tested_cell(evidence, ("nx",), {("nx", NX)})
    assert cells["tested"].startswith(f"tested on {evidence.event} in ")


def test_the_real_recipes_matrix_leaves_nx_out_and_says_why(real_matrices):
    m = collector_module()
    recipes = real_matrices["ci-recipes"]
    reason = nx_reason(m)

    assert "nx" not in {row.key for row in recipes.rows}
    assert f"Nx has no row here: {reason.text}." in recipes.notes
    assert reason.path == NX


def test_the_real_reusable_workflows_read_their_inputs(real_matrices):
    workflows = real_matrices["reusable-workflows"]

    scan = cells_of(workflows, "run-ash-security-scan")
    upload = cells_of(workflows, "upload-ash-sarif")

    assert scan["mode"] == "`local`"
    assert scan["python"] == "`3.12`"
    assert scan["runner"] == "`ubuntu-latest`: GitHub's current image, Linux x86-64"
    assert scan["installs"] == ", ".join(f"`{tool}`" for tool in TOOLS)
    assert scan["betterleaks"] == "off by default"
    # what callers pass is the repository's to change, so only the phrase is held
    assert scan["container"] in {
        "declared, not tested",
        "not measured",
        "tested on pull_request",
        "tested on pull_request, path-filtered",
    }
    assert re.fullmatch(r"all built-in|\d+ of \d+ built-in", scan["scanner_set"])
    assert upload["runner"] == scan["runner"]
    assert upload["scanner_set"] == "runs no scan"
    assert upload["container"] == "not declared"


def test_the_real_recipes_read_the_ci_pages(real_matrices):
    recipes = real_matrices["ci-recipes"]
    eight = ", ".join(f"`{tool}`" for tool in TOOLS)

    for kind in RECIPE_KINDS:
        cells = cells_of(recipes, kind)
        assert cells["tools"] == eight, kind
        assert cells["extras"] == "`cdk`", kind
        assert re.fullmatch(r"all built-in|\d+ of \d+ built-in", cells["scanner_set"])
    assert cells_of(recipes, "gitlab-ci")["runs_on"] == "`python:3.12`"
    assert cells_of(recipes, "gitlab-ci")["python"] == "`3.12`"
    assert cells_of(recipes, "jenkinsfile")["runs_on"] == "agent label `linux`"
    assert cells_of(recipes, "jenkinsfile")["python"] == "3.11 or later"
    assert (
        cells_of(recipes, "buildspec")["runs_on"]
        == "runtime-versions python 3.12, nodejs 22, ruby 3.3"
    )
    assert cells_of(recipes, "buildspec")["python"] == "`3.12`"
    assert (
        cells_of(recipes, "azure-pipelines")["runs_on"]
        == "`ubuntu-latest` (Microsoft-hosted agent)"
    )
    assert cells_of(recipes, "circleci")["runs_on"] == "`cimg/python:3.12-node`"
    assert cells_of(recipes, "circleci")["python"] == "`3.12`"


def test_the_real_recipes_with_every_tool_and_runtime_miss_no_built_in_scanner(
    real_matrices,
):
    recipes = real_matrices["ci-recipes"]

    for kind in ("gitlab-ci", "jenkinsfile", "buildspec", "circleci"):
        assert cells_of(recipes, kind)["scanner_set"] == "all built-in", kind


def test_the_real_recipe_cells_follow_the_runner_census_of_their_pages(real_matrices):
    m = collector_module()
    checks = m._docs_checks()
    recipes = real_matrices["ci-recipes"]
    evidence, pages, census = census_of_the_real_tree(m)

    for kind, system in m.CI_SYSTEMS.items():
        page = pages[system.guide]
        block = first_complete_block(checks, page, kind)
        if kind in m.NO_RECIPE or block is None:
            continue
        runners = [
            runner
            for (runner, leg_page), entries in census.legs.items()
            if leg_page == page.rel
            and any(entry.line == block.fence_line for entry in entries)
        ]
        unrun = any(
            entry.page == page.rel and entry.line == block.fence_line
            for entry in census.runner_none
        )
        if unrun:
            expected = NOT_RUN
        else:
            run_legs = {(runner, page.rel) for runner in runners}
            expected = expected_tested_cell(evidence, runners, run_legs)
        assert cells_of(recipes, kind)["tested"] == expected, kind


def test_the_real_facts_all_hold_in_the_tree():
    m = collector_module()

    assert m.check_cited(m.FACTS, REPO_ROOT) == []
    assert (
        m.check_cited(
            {f"internal/{key}": (fact,) for key, fact in m.INTERNAL_WORKFLOWS.items()},
            REPO_ROOT,
        )
        == []
    )
    assert (
        m.check_cited(
            {f"no-recipe/{kind}": (fact,) for kind, fact in m.NO_RECIPE.items()},
            REPO_ROOT,
        )
        == []
    )
