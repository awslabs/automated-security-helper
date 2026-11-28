"""The CI deploy-pattern collector: CI systems, reusable workflows and CI recipes.

scripts/_matrix_deploy_ci.py builds three matrices from the code the project already
holds: the CI systems the docs checks know (one row per ``CI_KINDS`` member), the
reusable workflows under .github/workflows (every workflow whose ``on:`` holds
``workflow_call``), and the CI recipes the CI pages show (the first complete pipeline of
each kind on its page). A collector that built rows from whatever it found would pass
every positive test below, so the tests plant what must change a cell or be refused: a
fixture page whose GitLab block names another Python, a recipe with one tool taken out, a
CI kind or a ``workflow_call`` workflow with no row, a cited fact whose needle is gone, a
``runs-on`` label that the runner-label table does not list, a pipeline marked as run by
no runner, a page only a Docs CI Runners leg names. Each plant has a control beside it
that shows the same tree passing, so a refusal is the plant's and not the fixture's.

The fixtures are small trees in a temporary directory. The collector is given a small
registry and display table to read them against, so a fixture holds two CI kinds, not
seven, and a test that wants the real tree reads REPO_ROOT instead.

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
#: The CI kinds whose page carries a recipe row.
RECIPE_KINDS = ("gitlab-ci", "jenkinsfile", "buildspec", "azure-pipelines", "circleci")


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


def gitlab_page(
    *,
    image="python:3.12",
    apt=APT,
    spec="automated-security-helper[cdk]",
    tools=TOOLS,
    before="",
):
    """A GitLab CI page with one recipe block, written the way the real page writes it."""
    flags = " ".join(f"--tool {tool}" for tool in tools)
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
        f"    - 'apt-get update -o Acquire::Retries=3 && apt-get install -y -o Acquire::Retries=3 --no-install-recommends {apt}'\n"
        "    - python -m venv /opt/ash\n"
        '    - /opt/ash/bin/pip install --quiet "$INSTALL_SPEC"\n'
        f"""    - 'cd "$(mktemp -d)" && ash dependencies install {flags}'\n"""
        "  script:\n"
        "    - ash scan --mode local --no-progress --fail-on-findings\n"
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


def github_actions_args(m):
    """The fixtures' registry and display table with a GitHub Actions kind added: its
    local runner is act and its guide page is GITHUB."""
    args = fixture_args(m)
    registries, display = args["registries"], args["display"]
    return {
        "registries": m.Registries(
            kinds=registries.kinds | {"github-actions"},
            runners={**registries.runners, "github-actions": ("act",)},
            events={**registries.events, "github-actions": ("pull_request", "push")},
        ),
        "display": {
            **display,
            "github-actions": m.CiSystem("GitHub Actions", GITHUB, False),
        },
    }


def azure_page(
    *, vm_image="ubuntu-latest", python="3.12", apt="ruby-dev libyaml-dev", tools=TOOLS
):
    flags = " ".join(f"--tool {tool}" for tool in tools)
    return (
        "# Run ASH in other CI systems\n\n"
        "<!-- doctest: config kind=azure-pipelines -->\n"
        "```yaml\n"
        "pool:\n"
        f"  vmImage: {vm_image}\n"
        "variables:\n"
        '  INSTALL_SPEC: "automated-security-helper[cdk] @ git+https://github.com/awslabs/automated-security-helper.git@v3.8.0"\n'
        "steps:\n"
        "  - task: UsePythonVersion@0\n"
        "    inputs:\n"
        f'      versionSpec: "{python}"\n'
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
):
    """The Docs CI Runners workflow in the shape the real one has: include-only legs."""
    include = "".join(
        f"          - runner: {runner}\n            page: {page}\n"
        for runner, page in legs
    )
    return (
        f"name: {name}\n"
        "on:\n"
        f"  {event}:\n"
        "    paths:\n"
        '      - "docs/**"\n'
        "  workflow_dispatch: {}\n"
        "jobs:\n"
        "  legs:\n"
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
):
    """A reusable scan workflow: inputs with defaults, a runs-on that reads the runner
    input, the uvx source with its extras and a Ruby step guarded by an install input."""
    inputs = "".join(
        f"      install-{tool}:\n        required: false\n        default: {flag}\n"
        "        type: boolean\n"
        for tool, flag in installs
    )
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
        "        if: inputs.install-cfn-nag\n"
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


def caller_workflow(*, given="      ash-mode: container\n", condition=""):
    """A workflow of this repository that calls the scan workflow with ``given``."""
    return (
        "name: Repo scan\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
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
        "gitlab-ci": m.CiSystem("GitLab CI/CD", GITLAB, True),
        "azure-pipelines": m.CiSystem("Azure Pipelines", OTHER, True),
    }
    args = {
        "registries": registries,
        "display": display,
        "workflows": {"run-ash-security-scan": GITHUB, "upload-ash-sarif": GITHUB},
        "internal": {},
        "facts": {},
    }
    args.update(override)
    return args


def build(m, root, **override):
    return m.deploy_ci_matrices(root, **fixture_args(m, **override))


def cells_of(matrix, key):
    return dict(next(row for row in matrix.rows if row.key == key).cells)


def runtime_fact(m):
    return m.Cited(
        "GitHub's Ubuntu runners include Node.js and npm",
        GITHUB,
        RUNTIME_SENTENCE,
        runtimes=frozenset({"node", "npm"}),
    )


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
        "ghost-ci": m.CiSystem("Ghost CI", GITLAB, False),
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


def test_a_leg_on_another_page_does_not_test_a_recipe_on_this_one(tmp_path):
    m = collector_module()
    elsewhere = runners_workflow(legs=(("gitlab-ci-local", OTHER),))
    root = plant(tmp_path, {RUNNERS: elsewhere})

    systems, _workflows, recipes = build(m, root)

    assert cells_of(systems, "gitlab-ci")["tested"].startswith("tested on pull_request")
    assert cells_of(recipes, "gitlab-ci")["tested"] == "declared, not tested"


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


def test_the_tested_cell_is_judged_by_every_runner_of_the_kind(tmp_path):
    m = collector_module()
    evidence = m.RunnerEvidence(
        workflow="Docs CI Runners",
        event="pull_request",
        path_filtered=False,
        legs=frozenset({("a", "p.md")}),
    )

    both = m.tested_cell(("a", "b"), evidence, page=None)
    only_a = m.tested_cell(("a",), evidence, page=None)

    assert both == "declared, not tested"
    assert only_a == "tested on pull_request in Docs CI Runners"
    assert m.tested_cell((), evidence, page=None) == "not tested"
    assert m.tested_cell(("a",), evidence, page="q.md") == "declared, not tested"
    assert m.tested_cell(("a",), evidence, page="p.md").startswith("tested on")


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


def github_cells(m, root):
    """The github-actions row of the CI systems matrix for the fixture tree at ``root``."""
    systems, _w, _r = build(m, root, **github_actions_args(m))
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

    cells = github_cells(m, plant(tmp_path, files))

    assert cells["docs_examples"] == "run by its local runner"
    assert cells["tested"] == "tested on pull_request in Docs CI Runners, path-filtered"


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
    files = {GITHUB: guide_page(extra=github_block(UNRUN_GITHUB_MARKER))}
    named = {
        **files,
        SECOND: second_page(),
        RUNNERS: runners_workflow(legs=LEGS_WITH_SECOND),
    }
    unnamed = {
        **files,
        SECOND: second_page(),
        RUNNERS: runners_workflow(legs=LEGS_WITHOUT_SECOND),
    }

    args = github_actions_args(m)
    *_, with_leg = build(m, plant(tmp_path / "named", named), **args)
    *_, without_leg = build(m, plant(tmp_path / "unnamed", unnamed), **args)

    assert [dict(row.cells) for row in with_leg.rows] == [
        dict(row.cells) for row in without_leg.rows
    ]
    assert with_leg.notes == without_leg.notes


def test_a_leg_that_names_a_page_that_does_not_exist_is_refused_naming_the_page(
    tmp_path,
):
    m, md = collector_module(), model()
    gone = "docs/content/gone.md"
    args = github_actions_args(m)
    named = {SECOND: second_page(), RUNNERS: runners_workflow(legs=LEGS_WITH_SECOND)}
    build(m, plant(tmp_path / "control", named), **args)

    missing = runners_workflow(legs=(("gitlab-ci-local", GITLAB), ("act", gone)))
    with pytest.raises(md.ModelError, match=re.escape(gone)):
        build(m, plant(tmp_path / "plant", {RUNNERS: missing}), **args)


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
    changed = scan_workflow(
        python="3.13",
        runner="ubuntu-24.04-arm",
        installs=(("grype", "false"), ("syft", "true")),
        betterleaks="true",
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


def container_cell(m, tmp_path, caller):
    """The scan workflow's container cell with ``caller`` (or no caller) in the tree."""
    files = {} if caller is None else {CALLER: caller}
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
    assert container == "tested on pull_request, push"
    assert conditional == "not measured"
    _s, workflows, _r = build(m, plant(tmp_path / "e"))
    assert cells_of(workflows, "upload-ash-sarif")["container"] == "not declared"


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


def test_a_kind_with_a_recipe_and_no_block_on_its_page_is_refused(tmp_path):
    m, md = collector_module(), model()
    root = plant(tmp_path, {GITLAB: "# Run ASH in GitLab CI\n\nNo pipeline yet.\n"})

    with pytest.raises(md.ModelError, match="gitlab-ci"):
        build(m, root)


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
    build(m, plant(tmp_path / "control"))

    with pytest.raises(md.ModelError, match=re.escape(OTHER)):
        build(m, plant(tmp_path / "plant", drop=(OTHER,)))


# ---------------------------------------------------------------------------
# The second sources
# ---------------------------------------------------------------------------


def all_registered(m):
    return m._DeployCiCollector(
        registered=lambda: frozenset({"ci-systems", "reusable-workflows", "ci-recipes"})
    )


def test_the_second_sources_stay_dormant_until_a_page_renders_the_matrix():
    m = collector_module()
    none = m._DeployCiCollector(registered=lambda: frozenset())
    one = m._DeployCiCollector(registered=lambda: frozenset({"ci-systems"}))

    assert none.second_sources() == []
    assert [source.matrix for source in one.second_sources()] == ["ci-systems"]
    assert [s.matrix for s in all_registered(m).second_sources()] == [
        "ci-systems",
        "reusable-workflows",
        "ci-recipes",
    ]


def test_the_collector_compares_only_the_matrices_the_real_registry_renders():
    """Which pages exist is the registry's to say: until a page names a section, nothing
    is compared, and the day a page does, the comparison starts with no edit here."""
    m = collector_module()
    page_sections = {
        name
        for spec in gen().load_destinations(SCRIPTS).pages
        for name in spec["sections"]
    }

    compared = {source.matrix for source in m.COLLECTOR.second_sources()}

    assert compared == page_sections & set(MATRIX_NAMES)


def second_source(m, matrix):
    """The one second source the collector offers for ``matrix`` once it is rendered."""
    (source,) = [s for s in all_registered(m).second_sources() if s.matrix == matrix]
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
        registered=lambda: frozenset(MATRIX_NAMES),
        registries=args["registries"],
        display=args["display"],
        internal=args["internal"],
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


def test_the_second_sources_agree_with_the_real_tree_rendered_into_a_planted_page(
    tmp_path,
):
    g, m = gen(), collector_module()
    from_real = m.deploy_ci_matrices(REPO_ROOT)
    matrices = {matrix.name: matrix for matrix in from_real}
    registry = planted_registry(g, tuple(matrices))
    root = tmp_path / "tree"
    g.write_all(root, g.render_all(matrices, registry))

    failures = g.second_source_failures(
        root,
        gate().compare_inventories,
        collectors=[all_registered(m)],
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


def test_the_ci_systems_second_source_goes_red_when_the_page_lacks_a_kind(tmp_path):
    g, m = gen(), collector_module()
    matrices = {x.name: x for x in build(m, plant(tmp_path / "fixture"))}
    registry = planted_registry(g, ("ci-systems",))
    root = tmp_path / "tree"
    g.write_all(root, g.render_all(matrices, registry))
    # The fixture page holds two kinds; the registry the source reads holds seven.
    failures = g.second_source_failures(
        root,
        gate().compare_inventories,
        collectors=[all_registered(m)],
        destinations=registry,
    )

    missing = set(m._docs_checks().CI_KINDS) - {"gitlab-ci", "azure-pipelines"}
    assert any(kind in " ".join(failures) for kind in missing), failures


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def test_the_real_matrices_render_through_the_generator_with_no_unread_command_text():
    g, m = gen(), collector_module()
    matrices = {x.name: x for x in m.deploy_ci_matrices(REPO_ROOT)}
    registry = planted_registry(g, ("ci-systems", "reusable-workflows", "ci-recipes"))

    rendering = g.render_all(matrices, registry)
    page = rendering.pages["docs/content/reference/support-matrix.md"]

    for heading in ("## CI systems", "## Reusable workflows", "## CI recipes"):
        assert heading in page
    assert not re.search(r"licen[cs]e|provenance", page, re.IGNORECASE)
    assert "| CI system |" in page and "| Workflow |" in page and "| Recipe |" in page


# ---------------------------------------------------------------------------
# The real tree
# ---------------------------------------------------------------------------


def real_matrices():
    m = collector_module()
    return {x.name: x for x in m.deploy_ci_matrices(REPO_ROOT)}


def test_the_real_tree_has_a_row_for_every_ci_kind_workflow_and_recipe():
    m = collector_module()
    checks = m._docs_checks()
    matrices = real_matrices()

    assert {row.key for row in matrices["ci-systems"].rows} == set(checks.CI_KINDS)
    assert {row.key for row in matrices["reusable-workflows"].rows} == {
        "run-ash-security-scan",
        "upload-ash-sarif",
    }
    assert {row.key for row in matrices["ci-recipes"].rows} == {
        "gitlab-ci",
        "jenkinsfile",
        "buildspec",
        "azure-pipelines",
        "circleci",
    }
    assert "ash-repo-docs" in m.INTERNAL_WORKFLOWS


def test_the_real_ci_systems_follow_the_registries_and_the_docs_runner_legs():
    m = collector_module()
    checks = m._docs_checks()
    systems = real_matrices()["ci-systems"]

    for kind, runners in checks.CI_RUNNERS.items():
        cells = cells_of(systems, kind)
        assert cells["runner"] == ", ".join(f"`{r}`" for r in runners)
        assert cells["docs_examples"] == "run by its local runner"
        assert cells["tested"].startswith("tested on pull_request in Docs CI Runners")
    for kind in checks.CI_KINDS - set(checks.CI_RUNNERS):
        cells = cells_of(systems, kind)
        assert cells["runner"] == "none"
        assert cells["docs_examples"] == "static checks only"
        assert cells["tested"] == "not tested"
    assert cells_of(systems, "github-actions")["events"] == "`pull_request`, `push`"
    assert cells_of(systems, "gitlab-ci")["events"] == "`push`, `merge_request`"
    assert cells_of(systems, "azure-pipelines")["docs_examples"] == "static checks only"
    assert cells_of(systems, "jenkins")["docs_examples"] == "static checks only"


def test_the_real_reusable_workflows_read_their_inputs():
    workflows = real_matrices()["reusable-workflows"]

    scan = cells_of(workflows, "run-ash-security-scan")
    upload = cells_of(workflows, "upload-ash-sarif")

    assert scan["mode"] == "`local`"
    assert scan["python"] == "`3.12`"
    assert scan["runner"] == "`ubuntu-latest`: GitHub's current image, Linux x86-64"
    assert scan["installs"] == ", ".join(f"`{tool}`" for tool in TOOLS)
    assert scan["betterleaks"] == "off by default"
    assert scan["container"] == "declared, not tested"
    assert re.fullmatch(r"all built-in|\d+ of \d+ built-in", scan["scanner_set"])
    assert upload["runner"] == scan["runner"]
    assert upload["scanner_set"] == "runs no scan"
    assert upload["container"] == "not declared"


def test_the_real_recipes_read_the_ci_pages():
    recipes = real_matrices()["ci-recipes"]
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
    assert cells_of(recipes, "azure-pipelines")["tested"] == "not tested"
    assert cells_of(recipes, "circleci")["runs_on"] == "`cimg/python:3.12-node`"
    assert cells_of(recipes, "circleci")["python"] == "`3.12`"
    assert cells_of(recipes, "gitlab-ci")["tested"].startswith("tested on pull_request")


def test_the_real_recipes_with_every_tool_and_runtime_miss_no_built_in_scanner():
    recipes = real_matrices()["ci-recipes"]

    for kind in ("gitlab-ci", "jenkinsfile", "buildspec", "circleci"):
        assert cells_of(recipes, kind)["scanner_set"] == "all built-in", kind


def test_the_real_recipe_cells_follow_the_runner_census_of_their_pages():
    m = collector_module()
    checks = m._docs_checks()
    recipes = real_matrices()["ci-recipes"]

    for kind, system in m.CI_SYSTEMS.items():
        if not system.recipe:
            continue
        page = checks.parse_page(REPO_ROOT / system.guide, REPO_ROOT)
        line = m._recipe_block(page, kind).fence_line
        census = checks.ci_runner_census([page])
        on_a_leg = any(
            entry.line == line for entries in census.legs.values() for entry in entries
        )
        unrun = any(entry.line == line for entry in census.runner_none)
        cell = cells_of(recipes, kind)["tested"]
        if unrun:
            assert cell == NOT_RUN, kind
        elif on_a_leg:
            assert cell.startswith("tested on pull_request"), kind
        else:
            assert cell == "not tested", kind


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
