# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The AWS deploy-target collector, scripts/_matrix_deploy_aws.py.

A collector that accepted every template, every module and every cited sentence would
pass each positive test below, so the tests first plant what must be refused (a template
no row covers, a stack id the app creates that has no template, a Terraform module with
no row, an image architecture that disagrees with the workload that runs it, a cited
sentence whose source no longer says it, a new install mode) and require a refusal that
names the thing. They then show that each cell follows its source: a changed compute
type, a changed size, a changed default, an aligned Terraform value, each in a copy of
the committed files, changes the cell it feeds and nothing else.

The collector reads files only. It starts no process, which the last group of tests
holds it to: a process-starting call is replaced with one that fails the test, and the
desk's stub directory on PATH has to stay unused as well.

Most tests read a copy of the files the collector opens under deploy/, in a temporary
tree, with a stand-in for the scanner cells so they need no ASH. The tests at the end
read the real registers through scripts/_install_routes.py.

Each test imports the script it checks inside the test, so a script that is missing
fails its own tests and no others.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
DEPLOY = REPO_ROOT / "deploy"

#: The targets in the order the registry lists them: the row key is the Terraform module.
TARGET_KEYS = (
    "ash-image-pipeline",
    "agentcore",
    "fargate",
    "codecommit-gate",
    "codepipeline-executor",
)
STACK_OF = {
    "ash-image-pipeline": "AshImagePipeline",
    "agentcore": "AshAgentCore",
    "fargate": "AshFargate",
    "codecommit-gate": "AshCodeCommitGate",
    "codepipeline-executor": "AshDistributedPipeline",
}


def _script(name: str):
    """Import scripts/<name>.py by its plain name, as the scripts import each other."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        return __import__(name)
    finally:
        sys.path.remove(str(SCRIPTS))


def mod():
    return _script("_matrix_deploy_aws")


def model():
    return _script("_support_model")


def fake_scanners(m):
    """A stand-in for the scanner cells, so a test of the readers needs no ASH."""

    def read(envs):
        return m.ScannerCells(
            count="all built-in", builtin="`bandit`", alpha="`opengrep`"
        )

    return read


def collect(root, **kwargs):
    m = mod()
    return m.collect_matrices(root, scanners=fake_scanners(m), **kwargs)


def rows_of(matrices, name):
    return {row.key: row for row in matrices[name].rows}


def cell(matrices, name, key, column):
    return rows_of(matrices, name)[key].cells[column]


#: What the collector opens under deploy/, beyond the templates and the Terraform files
#: that the fixture finds by their names: the CDK app, the two READMEs and the stack
#: source the cited facts name, and the construct's package file and two source files.
LAB_FILES = (
    "README.md",
    "cdk/README.md",
    "cdk/bin/ash.ts",
    "cdk/lib/ash-agentcore-stack.ts",
    "cdk-constructs/package.json",
    "cdk-constructs/src/ash-scan-step.ts",
    "cdk-constructs/src/types.ts",
)


@pytest.fixture
def lab(tmp_path):
    """The files the collector opens under deploy/, copied to a tree to damage.

    They are copied one by one: a walk of deploy/ would enter deploy/cdk/node_modules
    and deploy/cdk-constructs/node_modules, and no test may walk a directory that holds
    one (tests/unit/test_repo_walkers_skip_scratch.py). The templates and each module's
    Terraform files are found by name at one level, as the collector finds them.
    """
    root = tmp_path / "tree"
    copied = [DEPLOY / name for name in LAB_FILES]
    copied += (DEPLOY / "cdk" / "templates").glob("*.template.json")
    for variables in (DEPLOY / "terraform" / "modules").glob("*/variables.tf"):
        copied += variables.parent.glob("*.tf")
    for source in copied:
        target = root / "deploy" / source.relative_to(DEPLOY)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    return root


def template_path(root, stack):
    return root / "deploy" / "cdk" / "templates" / f"{stack}.template.json"


def edit_template(root, stack, edit):
    path = template_path(root, stack)
    data = json.loads(path.read_text(encoding="utf-8"))
    edit(data)
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")


def pad_template(root, stack, size):
    """Rewrite a committed template, whitespace added, so it is exactly ``size`` bytes."""
    path = template_path(root, stack)
    text = json.dumps(json.loads(path.read_text(encoding="utf-8")), indent=1)
    text += " " * (size - len(text.encode("utf-8")))
    path.write_bytes(text.encode("utf-8"))
    assert path.stat().st_size == size


def edit_text(path, old, new, count=1):
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} is not in {path.name}"
    path.write_text(text.replace(old, new, count), encoding="utf-8")


def module_file(root, module, name):
    return root / "deploy" / "terraform" / "modules" / module / name


# ---------------------------------------------------------------------------
# Planted templates, one per resource shape
# ---------------------------------------------------------------------------

IMAGES = {
    "arm64": "aws/codebuild/amazonlinux-aarch64-standard:3.0",
    "x86_64": "aws/codebuild/amazonlinux-x86_64-standard:5.0",
}
ENV_TYPES = {"arm64": "ARM_CONTAINER", "x86_64": "LINUX_CONTAINER"}
PLATFORMS = {"arm64": "arm64", "x86_64": "amd64"}


def image_build(arch="arm64", stage="non-root", compute="BUILD_GENERAL1_LARGE"):
    """A CodeBuild project the way the image build is declared: the platform variable
    marks it, and the Dockerfile stage is in the buildspec text."""
    return {
        "Type": "AWS::CodeBuild::Project",
        "Properties": {
            "Environment": {
                "Type": ENV_TYPES[arch],
                "ComputeType": compute,
                "Image": IMAGES[arch],
                "PrivilegedMode": True,
                "EnvironmentVariables": [
                    {"Name": "ASH_VERSION", "Type": "PLAINTEXT", "Value": "v1"},
                    {
                        "Name": "ASH_BUILD_PLATFORM",
                        "Type": "PLAINTEXT",
                        "Value": PLATFORMS[arch],
                    },
                ],
            },
            "TimeoutInMinutes": 120,
            "Source": {
                "Type": "NO_SOURCE",
                "BuildSpec": {
                    "Fn::Join": [
                        "",
                        [
                            f"docker build --target {stage} -t x .",
                            {"Ref": "AWS::Region"},
                        ],
                    ]
                },
            },
        },
    }


def template(resources, parameters=None, outputs=None, description="A planted stack."):
    data = {
        "Description": description,
        "Parameters": parameters or {"AshVersion": {"Type": "String", "Default": "v1"}},
        "Resources": resources,
    }
    if outputs:
        data["Outputs"] = outputs
    return data


def agentcore_shape():
    return template(
        {
            "Runtime": {"Type": "AWS::BedrockAgentCore::Runtime", "Properties": {}},
            "ImageBuild": image_build("arm64", "non-root"),
        }
    )


def fargate_shape(cpu="X86_64"):
    return template(
        {
            "Service": {
                "Type": "AWS::ECS::Service",
                "Properties": {"LaunchType": "FARGATE"},
            },
            "Task": {
                "Type": "AWS::ECS::TaskDefinition",
                "Properties": {
                    "RuntimePlatform": {
                        "CpuArchitecture": cpu,
                        "OperatingSystemFamily": "LINUX",
                    }
                },
            },
            "ImageBuild": image_build("x86_64", "non-root"),
        }
    )


def lambda_shape(architectures=None):
    scan = {
        "PackageType": "Image",
        "MemorySize": 10240,
        "Timeout": 900,
        "EphemeralStorage": {"Size": 4096},
    }
    if architectures is not None:
        scan["Architectures"] = architectures
    return template(
        {
            "Scan": {"Type": "AWS::Lambda::Function", "Properties": scan},
            "Starter": {
                "Type": "AWS::Lambda::Function",
                "Properties": {"Runtime": "python3.15", "Timeout": 60},
            },
            "ImageBuild": image_build("x86_64", "ci"),
        }
    )


def pipeline_shape(provider="S3"):
    return template(
        {
            "Pipeline": {
                "Type": "AWS::CodePipeline::Pipeline",
                "Properties": {
                    "Stages": [
                        {
                            "Name": "Source",
                            "Actions": [
                                {
                                    "Name": "Source",
                                    "ActionTypeId": {
                                        "Category": "Source",
                                        "Provider": provider,
                                    },
                                }
                            ],
                        },
                        {
                            "Name": "Scan",
                            "Actions": [
                                {
                                    "Name": "Shard0",
                                    "ActionTypeId": {
                                        "Category": "Build",
                                        "Provider": "CodeBuild",
                                    },
                                }
                            ],
                        },
                    ]
                },
            },
            "ImageBuild": image_build("x86_64", "ci"),
        },
        outputs={"ShardCount": {"Value": "4"}},
    )


def image_only_shape():
    return template(
        {
            "Arm": image_build("arm64", "non-root"),
            "Amd": image_build("x86_64", "ci"),
        }
    )


# ---------------------------------------------------------------------------
# One row per resource shape
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_each_resource_shape_gives_its_workload_architecture_and_stage():
    m = mod()
    cases = (
        (agentcore_shape(), ("Bedrock AgentCore runtime",), ("arm64",), ("non-root",)),
        (fargate_shape(), ("ECS service on Fargate",), ("x86_64",), ("non-root",)),
        (lambda_shape(), ("container Lambda function",), ("x86_64",), ("ci",)),
        (
            pipeline_shape(),
            ("CodePipeline pipeline of CodeBuild jobs",),
            ("x86_64",),
            ("ci",),
        ),
        (image_only_shape(), (), ("arm64", "x86_64"), ("ci", "non-root")),
    )
    for data, workloads, architectures, stages in cases:
        facts = m.template_facts("AshPlanted", data, 100)
        assert facts.workloads == workloads
        assert tuple(sorted({b.architecture for b in facts.builds})) == architectures
        assert tuple(sorted({s for b in facts.builds for s in b.stages})) == stages


@pytest.mark.unit
def test_the_container_lambda_is_sized_and_the_bootstrap_function_is_not_a_workload():
    facts = mod().template_facts("AshPlanted", lambda_shape(), 100)
    assert facts.lambda_sizing == (
        "10240 MB memory, 900 s timeout, 4096 MB ephemeral storage"
    )
    assert facts.workloads == ("container Lambda function",)


@pytest.mark.unit
def test_the_pipeline_shape_gives_its_shard_count_and_its_source_provider():
    facts = mod().template_facts("AshPlanted", pipeline_shape("CodeCommit"), 100)
    assert facts.shards == 4
    assert facts.pipeline_sources == ("CodeCommit repository",)
    assert mod().template_facts("AshPlanted", agentcore_shape(), 100).shards is None


@pytest.mark.unit
def test_a_pipeline_source_provider_with_no_wording_is_refused():
    with pytest.raises(model().ModelError, match="GitHub"):
        mod().template_facts("AshPlanted", pipeline_shape("GitHub"), 100)


@pytest.mark.unit
def test_an_ecs_service_that_is_not_fargate_is_refused():
    data = fargate_shape()
    data["Resources"]["Service"]["Properties"]["LaunchType"] = "EC2"
    with pytest.raises(model().ModelError, match="EC2"):
        mod().template_facts("AshPlanted", data, 100)


@pytest.mark.unit
def test_a_build_environment_type_with_no_architecture_is_refused():
    data = agentcore_shape()
    data["Resources"]["ImageBuild"]["Properties"]["Environment"]["Type"] = (
        "LINUX_GPU_CONTAINER"
    )
    with pytest.raises(model().ModelError, match="LINUX_GPU_CONTAINER"):
        mod().template_facts("AshPlanted", data, 100)


@pytest.mark.unit
def test_a_platform_variable_that_disagrees_with_the_environment_type_is_refused():
    data = agentcore_shape()
    env = data["Resources"]["ImageBuild"]["Properties"]["Environment"]
    env["EnvironmentVariables"][1]["Value"] = "amd64"
    with pytest.raises(model().ModelError, match="amd64"):
        mod().template_facts("AshPlanted", data, 100)


# ---------------------------------------------------------------------------
# The architecture the workload runs must be the one the image was built for
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_an_ecs_architecture_that_differs_from_the_image_architecture_fails():
    m = mod()
    assert m.template_facts("AshPlanted", fargate_shape("X86_64"), 100)
    with pytest.raises(model().ModelError) as raised:
        m.template_facts("AshPlanted", fargate_shape("ARM64"), 100)
    assert "ARM64" in str(raised.value) and "x86_64" in str(raised.value)


@pytest.mark.unit
def test_a_container_lambda_architecture_that_differs_from_the_image_fails():
    m = mod()
    assert m.template_facts("AshPlanted", lambda_shape(["x86_64"]), 100)
    assert m.template_facts("AshPlanted", lambda_shape(None), 100)
    with pytest.raises(model().ModelError, match="arm64"):
        m.template_facts("AshPlanted", lambda_shape(["arm64"]), 100)


@pytest.mark.unit
def test_the_committed_fargate_template_is_refused_once_its_task_runs_arm64(lab):
    def edit(data):
        for resource in data["Resources"].values():
            if resource["Type"] == "AWS::ECS::TaskDefinition":
                resource["Properties"]["RuntimePlatform"]["CpuArchitecture"] = "ARM64"

    edit_template(lab, "AshFargate", edit)
    with pytest.raises(model().ModelError, match="AshFargate"):
        collect(lab)


# ---------------------------------------------------------------------------
# The real files give the real cells
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_every_family_is_collected_and_has_both_views_within_the_readme_budget():
    m, s = mod(), model()
    matrices = collect(REPO_ROOT)
    assert set(matrices) == set(m.MATRIX_NAMES)
    for matrix in matrices.values():
        assert matrix.columns_in(s.README), matrix.name
        assert matrix.columns_in(s.DOCS), matrix.name
        assert len(matrix.columns_in(s.README)) <= s.README_MAX_COLUMNS, matrix.name


@pytest.mark.unit
def test_the_targets_matrix_has_one_row_for_each_stack_and_module_pair():
    matrices = collect(REPO_ROOT)
    assert set(rows_of(matrices, "aws-targets")) == set(TARGET_KEYS)
    for key in TARGET_KEYS:
        assert cell(matrices, "aws-targets", key, "cdk_template") == (
            f"`{STACK_OF[key]}`"
        )
        assert cell(matrices, "aws-targets", key, "terraform_module") == f"`{key}`"


@pytest.mark.unit
def test_the_targets_matrix_states_compute_architecture_and_the_distribution_fact():
    matrices = collect(REPO_ROOT)
    expected = {
        "ash-image-pipeline": ("image build only", "arm64 and x86_64"),
        "agentcore": ("Bedrock AgentCore runtime", "arm64"),
        "fargate": ("ECS service on Fargate", "x86_64"),
        "codecommit-gate": ("container Lambda function", "x86_64"),
        "codepipeline-executor": (
            "CodePipeline pipeline of CodeBuild jobs",
            "x86_64",
        ),
    }
    for key, (compute, architecture) in expected.items():
        assert cell(matrices, "aws-targets", key, "compute") == compute
        assert cell(matrices, "aws-targets", key, "architecture") == architecture
        assert cell(matrices, "aws-targets", key, "image") == (
            "no published image; every target builds it in your account"
        )


@pytest.mark.unit
def test_the_targets_matrix_summarizes_each_target_from_its_template_description():
    matrices = collect(REPO_ROOT)
    for key, stack in STACK_OF.items():
        data = json.loads(template_path(REPO_ROOT, stack).read_text(encoding="utf-8"))
        summary = cell(matrices, "aws-targets", key, "summary")
        assert data["Description"].startswith(summary)
        assert summary.endswith(".")


@pytest.mark.unit
def test_deployment_evidence_is_cited_where_it_exists_and_absent_elsewhere():
    matrices = collect(REPO_ROOT)
    evidence = {
        key: cell(matrices, "aws-targets", key, "evidence") for key in TARGET_KEYS
    }
    assert evidence["agentcore"].startswith("confirmed by two deployments")
    assert evidence["fargate"] == "image built and deployed"
    assert evidence["codecommit-gate"] == "image built and deployed"
    assert evidence["codepipeline-executor"] == "no deployment recorded"
    assert evidence["ash-image-pipeline"] == "no deployment recorded"


@pytest.mark.unit
def test_the_cdk_matrix_reads_stage_environment_sizing_shards_and_source():
    matrices = collect(REPO_ROOT)
    name = "aws-cdk-templates"
    stages = {
        "ash-image-pipeline": "ci and non-root",
        "agentcore": "non-root",
        "fargate": "non-root",
        "codecommit-gate": "ci",
        "codepipeline-executor": "ci",
    }
    for key, stage in stages.items():
        assert cell(matrices, name, key, "image_stage") == stage
    assert cell(matrices, name, "agentcore", "build_environment") == (
        "`aws/codebuild/amazonlinux-aarch64-standard:3.0` on BUILD_GENERAL1_LARGE, "
        "privileged, 120 minutes"
    )
    assert cell(matrices, name, "fargate", "build_environment") == (
        "`aws/codebuild/amazonlinux-x86_64-standard:5.0` on BUILD_GENERAL1_LARGE, "
        "privileged, 120 minutes"
    )
    both = cell(matrices, name, "ash-image-pipeline", "build_environment")
    assert "amazonlinux-aarch64-standard:3.0" in both
    assert "amazonlinux-x86_64-standard:5.0" in both
    assert cell(matrices, name, "codecommit-gate", "lambda_sizing") == (
        "10240 MB memory, 900 s timeout, 4096 MB ephemeral storage"
    )
    assert cell(matrices, name, "agentcore", "lambda_sizing") == "none"
    assert cell(matrices, name, "codepipeline-executor", "shards") == "4"
    assert cell(matrices, name, "agentcore", "shards") == "none"
    assert cell(matrices, name, "codepipeline-executor", "pipeline_source") == (
        "S3 object"
    )
    assert cell(matrices, name, "fargate", "pipeline_source") == "none"


@pytest.mark.unit
def test_target_specific_parameters_are_the_ones_not_every_workload_template_declares():
    matrices = collect(REPO_ROOT)
    name = "aws-cdk-templates"
    assert cell(matrices, name, "agentcore", "parameters") == (
        "`McpAllowedHost`, `McpAuthHeaderName`, `McpAuthHeaderValue`, "
        "`McpMountPath`, `McpStatelessHttp`"
    )
    assert cell(matrices, name, "fargate", "parameters") == (
        "`McpAllowedHost`, `McpAuthHeaderName`, `McpAuthHeaderValue`, "
        "`McpIngressCidr`, `McpMountPath`, `McpStatelessHttp`"
    )
    assert cell(matrices, name, "codecommit-gate", "parameters") == (
        "`ApprovalGate`, `ChangedFilesOnly`, `CodeCommitRepositoryArn`, "
        "`MinSeverity`, `ScanEgressCidr`, `VpcId`, `VpcSubnetIds`"
    )
    assert cell(matrices, name, "codepipeline-executor", "parameters") == "none"
    assert cell(matrices, name, "ash-image-pipeline", "parameters") == "none"


@pytest.mark.unit
def test_the_terraform_matrix_reads_versions_architecture_variables_and_shards():
    matrices = collect(REPO_ROOT)
    name = "aws-terraform-modules"
    assert set(rows_of(matrices, name)) == set(TARGET_KEYS)
    versions = {
        "ash-image-pipeline": "1.5.0 or later",
        "agentcore": "1.5.0 or later",
        "fargate": "1.9.0 or later",
        "codecommit-gate": "1.9.0 or later",
        "codepipeline-executor": "1.9.0 or later",
    }
    for key, words in versions.items():
        assert cell(matrices, name, key, "terraform_version") == words
        assert cell(matrices, name, key, "aws_provider") == ("6.62 or later, below 7.0")
    assert cell(matrices, name, "ash-image-pipeline", "architecture") == (
        "`target_architecture` (default `x86_64`; one of `x86_64`, `arm64`)"
    )
    assert cell(matrices, name, "fargate", "architecture") == (
        "`cpu_architecture` (default `X86_64`; one of `X86_64`, `ARM64`)"
    )
    assert cell(matrices, name, "codecommit-gate", "architecture") == (
        "`lambda_architecture` (default `x86_64`; one of `x86_64`, `arm64`)"
    )
    assert cell(matrices, name, "agentcore", "architecture") == "none"
    assert cell(matrices, name, "codepipeline-executor", "shards") == (
        "default 4, 1 to 100"
    )
    assert cell(matrices, name, "codepipeline-executor", "pipeline_source") == (
        "CodeCommit repository"
    )
    assert cell(matrices, name, "fargate", "pipeline_source") == "none"


@pytest.mark.unit
def test_the_variable_contract_maps_each_shared_name_and_lists_who_declares_it():
    matrices = collect(REPO_ROOT)
    name = "aws-variable-contract"
    contract = rows_of(matrices, name)
    assert contract["ash-offline-mode"].cells["terraform_name"] == "`ash_offline_mode`"
    for module in TARGET_KEYS:
        assert contract["ash-offline-mode"].cells[module.replace("-", "_")] == "yes"
    arn = contract["code-commit-repository-arn"]
    assert arn.cells["terraform_name"] == "`codecommit_repository_arn`"
    assert [arn.cells[k.replace("-", "_")] for k in TARGET_KEYS] == [
        "no",
        "no",
        "no",
        "yes",
        "yes",
    ]
    shards = contract["shard-count"]
    assert shards.cells["parameter"] == "`ShardCount`"
    assert shards.cells["codepipeline_executor"] == "yes"
    assert shards.cells["fargate"] == "no"
    ingress = contract["mcp-ingress-cidr"]
    assert ingress.cells["terraform_name"] == "`ingress_cidr_blocks`"
    assert ingress.cells["fargate"] == "yes" and ingress.cells["agentcore"] == "no"
    tag = contract["ash-image-tag"]
    assert tag.cells["terraform_name"] == "`image_tag`"
    assert tag.cells["ash_image_pipeline"] == "yes"
    assert tag.cells["codecommit_gate"] == "yes"
    assert tag.cells["fargate"] == "no"


@pytest.mark.unit
def test_the_variable_contract_covers_every_cloudformation_parameter_and_the_shard_count():
    matrices = collect(REPO_ROOT)
    names = set()
    for stack in STACK_OF.values():
        data = json.loads(template_path(REPO_ROOT, stack).read_text(encoding="utf-8"))
        names |= set(data["Parameters"])
    names.add("ShardCount")
    shown = {
        row.cells["parameter"].strip("`")
        for row in matrices["aws-variable-contract"].rows
    }
    assert shown == names


@pytest.mark.unit
def test_the_variable_contract_cell_turns_to_no_when_a_module_drops_a_variable(lab):
    path = module_file(lab, "agentcore", "variables.tf")
    text = path.read_text(encoding="utf-8")
    assert 'variable "mcp_mount_path"' in text
    path.write_text(
        text.replace('variable "mcp_mount_path"', 'variable "renamed_mount_path"'),
        encoding="utf-8",
    )
    matrices = collect(lab)
    assert (
        cell(matrices, "aws-variable-contract", "mcp-mount-path", "agentcore") == "no"
    )
    assert cell(matrices, "aws-variable-contract", "mcp-mount-path", "fargate") == "yes"


# ---------------------------------------------------------------------------
# A cell follows its source
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_a_changed_compute_type_changes_the_build_environment_cell(lab):
    before = cell(collect(lab), "aws-cdk-templates", "agentcore", "build_environment")

    def edit(data):
        for resource in data["Resources"].values():
            if resource["Type"] == "AWS::CodeBuild::Project":
                env = resource["Properties"]["Environment"]
                env["ComputeType"] = "BUILD_GENERAL1_MEDIUM"

    edit_template(lab, "AshAgentCore", edit)
    matrices = collect(lab)
    after = cell(matrices, "aws-cdk-templates", "agentcore", "build_environment")
    assert "BUILD_GENERAL1_LARGE" in before and "BUILD_GENERAL1_MEDIUM" in after
    assert cell(matrices, "aws-cdk-templates", "fargate", "build_environment") == (
        cell(collect(REPO_ROOT), "aws-cdk-templates", "fargate", "build_environment")
    )


@pytest.mark.unit
def test_a_changed_timeout_and_privilege_change_the_build_environment_cell(lab):
    def edit(data):
        for resource in data["Resources"].values():
            if resource["Type"] == "AWS::CodeBuild::Project":
                resource["Properties"]["TimeoutInMinutes"] = 30
                resource["Properties"]["Environment"]["PrivilegedMode"] = False

    edit_template(lab, "AshAgentCore", edit)
    after = cell(collect(lab), "aws-cdk-templates", "agentcore", "build_environment")
    assert after.endswith("unprivileged, 30 minutes")


@pytest.mark.unit
def test_a_changed_lambda_size_changes_the_sizing_cell(lab):
    def edit(data):
        for resource in data["Resources"].values():
            if resource["Type"] == "AWS::Lambda::Function":
                if resource["Properties"].get("PackageType") == "Image":
                    resource["Properties"]["MemorySize"] = 2048

    edit_template(lab, "AshCodeCommitGate", edit)
    sizing = cell(collect(lab), "aws-cdk-templates", "codecommit-gate", "lambda_sizing")
    assert sizing.startswith("2048 MB memory")


@pytest.mark.unit
def test_a_changed_stage_in_the_buildspec_changes_the_image_stage_cell(lab):
    path = template_path(lab, "AshCodeCommitGate")
    edit_text(path, "--target ci", "--target non-root", count=100)
    stage = cell(collect(lab), "aws-cdk-templates", "codecommit-gate", "image_stage")
    assert stage == "non-root"


@pytest.mark.unit
def test_a_template_size_of_51200_bytes_classifies_inline_and_one_more_does_not(lab):
    m = mod()
    assert m.INLINE_TEMPLATE_BYTES == 51_200
    assert m.launch_words(51_200) == "template body or URL"
    assert m.launch_words(51_201) == "template URL only"
    pad_template(lab, "AshAgentCore", 51_200)
    inline = cell(collect(lab), "aws-cdk-templates", "agentcore", "scripted_launch")
    pad_template(lab, "AshAgentCore", 51_201)
    over = cell(collect(lab), "aws-cdk-templates", "agentcore", "scripted_launch")
    assert inline == "template body or URL"
    assert over == "template URL only"


@pytest.mark.unit
def test_the_committed_templates_classify_as_the_readme_says():
    matrices = collect(REPO_ROOT)
    name = "aws-cdk-templates"
    assert cell(matrices, name, "agentcore", "scripted_launch") == (
        "template body or URL"
    )
    for key in TARGET_KEYS:
        if key != "agentcore":
            assert cell(matrices, name, key, "scripted_launch") == "template URL only"


@pytest.mark.unit
@pytest.mark.parametrize(
    ("spec", "words"),
    [
        (">= 1.5.0", "1.5.0 or later"),
        (">=22", "22 or later"),
        ("~> 6.62", "6.62 or later, below 7.0"),
        ("~> 1.2.3", "1.2.3 or later, below 1.3.0"),
        ("^2.273.0", "2.273.0 or later, below 3.0.0"),
        ("^10.8.1", "10.8.1 or later, below 11.0.0"),
    ],
)
def test_a_version_constraint_is_worded_without_an_angle_bracket(spec, words):
    assert mod().version_words(spec) == words
    assert "<" not in words and ">" not in words


@pytest.mark.unit
@pytest.mark.parametrize("spec", ["< 2.0", "= 1.0.0", "^0.2.1", "latest", ""])
def test_a_version_constraint_with_no_wording_is_refused(spec):
    with pytest.raises(model().ModelError):
        mod().version_words(spec)


# ---------------------------------------------------------------------------
# Totality: every template, stack id and module has a row, and nothing else does
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_a_template_no_row_covers_fails_naming_it(lab):
    shutil.copy(template_path(lab, "AshAgentCore"), template_path(lab, "AshFoo"))
    with pytest.raises(model().ModelError, match="AshFoo"):
        collect(lab)


@pytest.mark.unit
def test_a_registered_stack_with_no_template_fails_naming_it(lab):
    template_path(lab, "AshFargate").unlink()
    with pytest.raises(model().ModelError, match="AshFargate"):
        collect(lab)


@pytest.mark.unit
def test_a_stack_id_the_app_creates_without_a_template_fails_the_cross_check(lab):
    app = lab / "deploy" / "cdk" / "bin" / "ash.ts"
    edit_text(
        app,
        "new AshFargateStack(app, 'AshFargate', { env });",
        "new AshFargateStack(app, 'AshFargate', { env });\n"
        "new AshFargateStack(app, 'AshFargateTwo', { env });",
    )
    with pytest.raises(model().ModelError, match="AshFargateTwo"):
        collect(lab)


@pytest.mark.unit
def test_a_template_the_app_never_creates_fails_the_cross_check(lab):
    app = lab / "deploy" / "cdk" / "bin" / "ash.ts"
    edit_text(app, "new AshFargateStack(app, 'AshFargate', { env });", "")
    with pytest.raises(model().ModelError, match="AshFargate"):
        collect(lab)


@pytest.mark.unit
def test_the_stack_ids_are_read_from_the_app_and_the_modules_from_their_directories(
    lab,
):
    m = mod()
    assert set(m.stack_names(lab)) == set(TARGET_KEYS)
    assert set(m.module_names(lab)) == set(TARGET_KEYS)
    app = lab / "deploy" / "cdk" / "bin" / "ash.ts"
    edit_text(
        app,
        "new AshFargateStack(app, 'AshFargate', { env });",
        "new AshFargateStack(app, 'AshFargate', { env });\n"
        "new AshFargateStack(app, 'AshFargateTwo', { env });",
    )
    assert "ash-fargate-two" in m.stack_names(lab)


@pytest.mark.unit
def test_a_terraform_module_with_variables_and_no_row_fails_naming_it(lab):
    ghost = lab / "deploy" / "terraform" / "modules" / "ghost"
    ghost.mkdir()
    (ghost / "variables.tf").write_text('variable "x" {}\n', encoding="utf-8")
    with pytest.raises(model().ModelError, match="ghost"):
        collect(lab)


@pytest.mark.unit
def test_a_directory_with_no_variables_file_is_not_a_module(lab):
    scratch = lab / "deploy" / "terraform" / "modules" / "scratch"
    scratch.mkdir()
    (scratch / "main.tf").write_text("# nothing\n", encoding="utf-8")
    assert set(rows_of(collect(lab), "aws-terraform-modules")) == set(TARGET_KEYS)


@pytest.mark.unit
def test_a_registered_module_that_is_gone_fails_naming_it(lab):
    shutil.rmtree(lab / "deploy" / "terraform" / "modules" / "fargate")
    with pytest.raises(model().ModelError, match="fargate"):
        collect(lab)


@pytest.mark.unit
def test_two_architecture_variables_in_one_module_are_refused(lab):
    path = module_file(lab, "fargate", "variables.tf")
    path.write_text(
        path.read_text(encoding="utf-8")
        + 'variable "host_architecture" {\n  type    = string\n  default = "x"\n}\n',
        encoding="utf-8",
    )
    with pytest.raises(model().ModelError, match="host_architecture"):
        collect(lab)


@pytest.mark.unit
def test_an_architecture_variable_whose_allowed_values_cannot_be_read_is_refused(lab):
    path = module_file(lab, "agentcore", "variables.tf")
    path.write_text(
        path.read_text(encoding="utf-8")
        + 'variable "cpu_architecture" {\n  type    = string\n  default = "arm64"\n}\n',
        encoding="utf-8",
    )
    with pytest.raises(model().ModelError, match="cpu_architecture"):
        collect(lab)


# ---------------------------------------------------------------------------
# Where the CDK and Terraform readers disagree
# ---------------------------------------------------------------------------

ASPECTS = {
    "executor-source",
    "architecture-choice",
    "x86-build-image",
    "rebuild-default",
}
DIFFER = "where-cdk-and-terraform-differ"


@pytest.mark.unit
def test_the_divergence_rows_list_the_four_aspects_on_the_shipped_files():
    matrices = collect(REPO_ROOT)
    rows = rows_of(matrices, DIFFER)
    assert set(rows) == ASPECTS
    assert rows["executor-source"].cells["cdk"] == "S3 object"
    assert rows["executor-source"].cells["terraform"] == "CodeCommit repository"
    assert rows["architecture-choice"].cells["cdk"] == "fixed in each template"
    assert rows["architecture-choice"].cells["terraform"] == (
        "a variable on ash-image-pipeline, fargate, and codecommit-gate"
    )
    assert rows["x86-build-image"].cells["cdk"] == (
        "`aws/codebuild/amazonlinux-x86_64-standard:5.0`"
    )
    assert rows["x86-build-image"].cells["terraform"] == (
        "`aws/codebuild/amazonlinux-x86_64-standard:6.0`"
    )
    assert rows["rebuild-default"].cells["cdk"] == "`cron(0 6 * * ? *)`"
    assert rows["rebuild-default"].cells["terraform"] == "`rate(1 day)`"


@pytest.mark.unit
def test_the_rebuild_row_drops_when_terraform_takes_the_cdk_schedule(lab):
    path = module_file(lab, "ash-image-pipeline", "variables.tf")
    text = path.read_text(encoding="utf-8")
    changed = re.sub(
        r'(default\s*=\s*)"rate\(1 day\)"', r'\1"cron(0 6 * * ? *)"', text, count=1
    )
    assert changed != text
    path.write_text(changed, encoding="utf-8")
    assert set(rows_of(collect(lab), DIFFER)) == ASPECTS - {"rebuild-default"}


@pytest.mark.unit
def test_the_image_row_drops_when_terraform_takes_the_cdk_x86_build_image(lab):
    for module in ("ash-image-pipeline", "codecommit-gate"):
        edit_text(
            module_file(lab, module, "main.tf"),
            "amazonlinux-x86_64-standard:6.0",
            "amazonlinux-x86_64-standard:5.0",
            count=10,
        )
    assert set(rows_of(collect(lab), DIFFER)) == ASPECTS - {"x86-build-image"}


@pytest.mark.unit
def test_the_source_row_drops_when_terraform_takes_the_cdk_source_provider(lab):
    path = module_file(lab, "codepipeline-executor", "main.tf")
    text = path.read_text(encoding="utf-8")
    changed = re.sub(
        r'(category\s*=\s*"Source".*?provider\s*=\s*)"CodeCommit"',
        r'\1"S3"',
        text,
        count=1,
        flags=re.DOTALL,
    )
    assert changed != text
    path.write_text(changed, encoding="utf-8")
    assert set(rows_of(collect(lab), DIFFER)) == ASPECTS - {"executor-source"}


@pytest.mark.unit
def test_the_architecture_row_drops_when_a_template_parameter_chooses_it_too(lab):
    def edit(data):
        data["Parameters"]["TargetArchitecture"] = {
            "Type": "String",
            "Default": "arm64",
        }

    edit_template(lab, "AshImagePipeline", edit)
    assert set(rows_of(collect(lab), DIFFER)) == ASPECTS - {"architecture-choice"}


@pytest.mark.unit
def test_every_divergence_drops_when_the_code_is_aligned_and_the_matrix_is_empty(lab):
    path = module_file(lab, "ash-image-pipeline", "variables.tf")
    text = re.sub(
        r'(default\s*=\s*)"rate\(1 day\)"',
        r'\1"cron(0 6 * * ? *)"',
        path.read_text(encoding="utf-8"),
        count=1,
    )
    path.write_text(text, encoding="utf-8")
    for module in ("ash-image-pipeline", "codecommit-gate"):
        edit_text(
            module_file(lab, module, "main.tf"),
            "amazonlinux-x86_64-standard:6.0",
            "amazonlinux-x86_64-standard:5.0",
            count=10,
        )
    executor = module_file(lab, "codepipeline-executor", "main.tf")
    executor.write_text(
        re.sub(
            r'(category\s*=\s*"Source".*?provider\s*=\s*)"CodeCommit"',
            r'\1"S3"',
            executor.read_text(encoding="utf-8"),
            count=1,
            flags=re.DOTALL,
        ),
        encoding="utf-8",
    )

    def edit(data):
        data["Parameters"]["TargetArchitecture"] = {
            "Type": "String",
            "Default": "arm64",
        }

    edit_template(lab, "AshImagePipeline", edit)
    aligned = collect(lab)[DIFFER]
    assert aligned.rows == () and aligned.members == frozenset()


# ---------------------------------------------------------------------------
# Cited facts: a sentence whose source no longer says it fails, naming its key
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_every_cited_fact_is_found_in_the_committed_files():
    m = mod()
    m.check_cited(REPO_ROOT)
    keys = [fact.key for fact in m.CITED]
    assert len(keys) == len(set(keys))
    for fact in m.CITED:
        assert fact.needles and fact.text and fact.path


@pytest.mark.unit
def test_a_cited_fact_whose_needle_is_gone_fails_naming_its_row_key(lab):
    edit_text(
        lab / "deploy" / "cdk" / "README.md",
        "Two AgentCore deployments have since closed the first two items",
        "Some deployments have since closed the first two items",
    )
    with pytest.raises(model().ModelError, match="agentcore-evidence"):
        collect(lab)


@pytest.mark.unit
def test_a_cited_file_that_is_gone_fails_naming_the_fact_and_the_path(lab):
    (lab / "deploy" / "cdk" / "lib" / "ash-agentcore-stack.ts").unlink()
    with pytest.raises(model().ModelError) as raised:
        collect(lab)
    assert "agentcore-arm64-only" in str(raised.value)
    assert "ash-agentcore-stack.ts" in str(raised.value)


@pytest.mark.unit
def test_a_needle_survives_the_cited_line_being_wrapped_differently(lab):
    path = lab / "deploy" / "cdk" / "README.md"
    edit_text(
        path,
        "have been built and deployed for AgentCore,",
        "have been built and\ndeployed for AgentCore,",
    )
    assert collect(lab)


@pytest.mark.unit
def test_the_distribution_fact_is_cited_and_fails_when_its_source_is_reworded(lab):
    m = mod()
    fact = next(f for f in m.CITED if f.key == "distribution")
    assert fact.path == "deploy/README.md"
    assert fact.text == "no published image; every target builds it in your account"
    edit_text(
        lab / "deploy" / "README.md",
        "them pull a prebuilt image, because there is no public one to pull",
        "them pull an image",
    )
    with pytest.raises(model().ModelError, match="distribution"):
        collect(lab)


@pytest.mark.unit
def test_the_inline_limit_is_cited_to_the_cdk_readme_and_fails_when_it_changes(lab):
    m = mod()
    fact = next(f for f in m.CITED if f.key == "inline-template-limit")
    assert fact.path == "deploy/cdk/README.md"
    assert f"{m.INLINE_TEMPLATE_BYTES:,} bytes" in " ".join(fact.needles)
    edit_text(
        lab / "deploy" / "cdk" / "README.md", "**51,200 bytes**", "**61,200 bytes**"
    )
    with pytest.raises(model().ModelError, match="inline-template-limit"):
        collect(lab)


@pytest.mark.unit
def test_a_limit_constant_that_disagrees_with_its_cited_sentence_is_refused(
    monkeypatch,
):
    m = mod()
    monkeypatch.setattr(m, "INLINE_TEMPLATE_BYTES", 51_201)
    with pytest.raises(model().ModelError, match="inline-template-limit"):
        collect(REPO_ROOT)


@pytest.mark.unit
def test_the_limits_matrix_lists_each_limit_with_its_targets_and_source():
    matrices = collect(REPO_ROOT)
    rows = rows_of(matrices, "aws-target-limits")
    assert "agentcore-arm64-only" in rows
    assert rows["agentcore-arm64-only"].cells["applies_to"] == "`agentcore`"
    assert rows["agentcore-arm64-only"].cells["source"] == (
        "`deploy/cdk/lib/ash-agentcore-stack.ts`"
    )
    rebuild = rows["rebuild-not-rolled-out"].cells["applies_to"]
    assert rebuild == "`agentcore`, `fargate`, `codecommit-gate`"


@pytest.mark.unit
def test_no_cell_or_text_of_any_matrix_states_a_license_or_a_provenance():
    for matrix in collect(REPO_ROOT).values():
        texts = [matrix.title, matrix.intro, *matrix.notes]
        texts += [column.header for column in matrix.columns]
        texts += [column.source for column in matrix.columns]
        texts += [cell_text for row in matrix.rows for cell_text in row.cells.values()]
        for text in texts:
            assert not re.search(r"licen[cs]e|provenance", text, re.IGNORECASE), text


# ---------------------------------------------------------------------------
# The CDK Pipelines construct
# ---------------------------------------------------------------------------

CONSTRUCT = "cdk-construct"
PROPERTIES = "cdk-construct-properties"
MODES = "cdk-install-modes"


@pytest.mark.unit
def test_the_construct_row_states_its_status_engine_peers_and_modes():
    matrices = collect(REPO_ROOT)
    (row,) = matrices[CONSTRUCT].rows
    assert row.key == "ash-scan-step"
    assert row.cells["status"] == "not published (private package)"
    assert row.cells["node"] == "22 or later"
    assert row.cells["cdk_lib"] == "2.273.0 or later, below 3.0.0"
    assert row.cells["constructs"] == "10.8.1 or later, below 11.0.0"
    assert row.cells["install_modes"] == "`pip`, `uvx`, `preinstalled`"
    assert row.cells["scanner_set"] == "not measured"


@pytest.mark.unit
def test_the_construct_scanner_set_is_not_measured_in_every_install_mode_row():
    matrices = collect(REPO_ROOT)
    assert set(rows_of(matrices, MODES)) == {"pip", "uvx", "preinstalled"}
    for row in matrices[MODES].rows:
        assert row.cells["scanner_set"] == "not measured"
        assert row.cells["installs"]


@pytest.mark.unit
def test_the_construct_properties_show_the_values_the_source_states_when_unset():
    matrices = collect(REPO_ROOT)
    rows = rows_of(matrices, PROPERTIES)
    assert rows["shard-count"].cells["value"] == "`1`"
    assert rows["install-mode"].cells["value"] == "`ASHInstallMode.PIP`"
    assert rows["severity-threshold"].cells["value"] == "`ASHSeverityThreshold.LOW`"
    assert rows["build-image"].cells["value"] == (
        "`codebuild.LinuxBuildImage.STANDARD_7_0`"
    )
    assert rows["compute-type"].cells["value"] == "`codebuild.ComputeType.SMALL`"
    assert rows["shard-count"].cells["property"] == "`shardCount`"
    assert "input" not in rows


@pytest.mark.unit
def test_a_default_the_comment_gives_in_words_reads_as_described_in_words():
    rows = rows_of(collect(REPO_ROOT), PROPERTIES)
    for key in (
        "version",
        "source-repository",
        "environment-variables",
        "extra-scan-arguments",
        "role-policy-statements",
    ):
        assert rows[key].cells["value"] == "described in words", key


@pytest.mark.unit
def test_a_quoted_default_reads_as_its_string_in_a_code_span():
    source = (DEPLOY / "cdk-constructs" / "src" / "ash-scan-step.ts").read_text(
        encoding="utf-8"
    )
    quoted = re.search(r"@default '([^']+)'", source)
    assert quoted, "the construct source has no quoted @default left to read"
    value = rows_of(collect(REPO_ROOT), PROPERTIES)["output-directory"].cells["value"]
    assert value == f"`{quoted.group(1)}`"


@pytest.mark.unit
def test_a_property_whose_comment_has_no_default_tag_reads_not_declared(lab):
    path = lab / "deploy" / "cdk-constructs" / "src" / "ash-scan-step.ts"
    text = path.read_text(encoding="utf-8")
    changed = re.sub(r"[ \t]*\* @default 1\n", "", text, count=1)
    assert changed != text
    path.write_text(changed, encoding="utf-8")
    assert cell(collect(lab), PROPERTIES, "shard-count", "value") == "not declared"


@pytest.mark.unit
def test_the_construct_properties_are_read_through_the_docs_checks_section_reader(
    monkeypatch,
):
    checks = docs_checks()
    planted = checks.Section(
        "planted",
        {"planted": checks.KeySpec(("planted",), default="42", syntax="text")},
    )
    monkeypatch.setattr(checks, "typescript_section", lambda of, code: (planted, None))
    rows = rows_of(collect(REPO_ROOT), PROPERTIES)
    assert set(rows) == {"planted"}
    assert rows["planted"].cells["value"] == "`42`"


@pytest.mark.unit
def test_a_props_interface_the_reader_cannot_read_is_refused_with_its_message(
    monkeypatch,
):
    checks = docs_checks()
    monkeypatch.setattr(
        checks, "typescript_section", lambda of, code: (None, "planted reader problem")
    )
    with pytest.raises(model().ModelError, match="planted reader problem"):
        collect(REPO_ROOT)


@pytest.mark.unit
def test_a_changed_default_in_the_construct_source_changes_its_cell(lab):
    path = lab / "deploy" / "cdk-constructs" / "src" / "ash-scan-step.ts"
    text = path.read_text(encoding="utf-8")
    changed = re.sub(r"(@default )1\b", r"\g<1>7", text, count=1)
    assert changed != text
    path.write_text(changed, encoding="utf-8")
    matrices = collect(lab)
    assert cell(matrices, PROPERTIES, "shard-count", "value") == "`7`"
    assert cell(matrices, PROPERTIES, "compute-type", "value") == (
        "`codebuild.ComputeType.SMALL`"
    )


@pytest.mark.unit
def test_a_new_install_mode_member_fails_totality_naming_it(lab):
    path = lab / "deploy" / "cdk-constructs" / "src" / "types.ts"
    edit_text(
        path,
        "PREINSTALLED = 'preinstalled',",
        "PREINSTALLED = 'preinstalled',\n  NIXED = 'nixed',",
    )
    with pytest.raises(model().ModelError, match="nixed"):
        collect(lab)


@pytest.mark.unit
def test_a_registered_install_mode_the_enum_no_longer_has_fails_naming_it(lab):
    path = lab / "deploy" / "cdk-constructs" / "src" / "types.ts"
    edit_text(path, "UVX = 'uvx',", "")
    with pytest.raises(model().ModelError, match="uvx"):
        collect(lab)


@pytest.mark.unit
def test_the_engine_and_peer_ranges_are_read_from_the_package_file(lab):
    path = lab / "deploy" / "cdk-constructs" / "package.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["engines"]["node"] = ">=24"
    data["peerDependencies"]["aws-cdk-lib"] = "^2.300.0"
    data["peerDependencies"]["constructs"] = "^10.9.0"
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (row,) = collect(lab)[CONSTRUCT].rows
    assert row.cells["node"] == "24 or later"
    assert row.cells["cdk_lib"] == "2.300.0 or later, below 3.0.0"
    assert row.cells["constructs"] == "10.9.0 or later, below 11.0.0"


@pytest.mark.unit
def test_a_construct_that_is_no_longer_private_needs_a_status_word_and_is_refused(lab):
    path = lab / "deploy" / "cdk-constructs" / "package.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["private"] = False
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(model().ModelError, match="private"):
        collect(lab)


@pytest.mark.unit
def test_a_peer_dependency_with_no_column_is_refused_naming_it(lab):
    path = lab / "deploy" / "cdk-constructs" / "package.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["peerDependencies"]["jsii-extra"] = "^1.0.0"
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(model().ModelError, match="jsii-extra"):
        collect(lab)


# ---------------------------------------------------------------------------
# The collector object, and its second source
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_the_generator_finds_the_collector_by_its_file_name():
    sys.path.insert(0, str(SCRIPTS))
    try:
        generator = __import__("generate_support_matrices")
    finally:
        sys.path.remove(str(SCRIPTS))
    names = [collector.name for collector in generator.discover_collectors(SCRIPTS)]
    assert "aws-deploy" in names


@pytest.mark.unit
def test_the_collector_has_the_name_collect_and_second_sources_the_generator_needs():
    collector = mod().COLLECTOR
    assert collector.name == "aws-deploy"
    assert callable(collector.collect) and callable(collector.second_sources)


@pytest.mark.unit
def test_no_second_source_is_declared_for_a_matrix_no_page_renders(monkeypatch):
    m = mod()
    monkeypatch.setattr(m, "rendered_matrices", lambda: frozenset())
    assert m.COLLECTOR.second_sources() == []


@pytest.mark.unit
def test_a_second_source_follows_the_matrix_once_a_page_renders_it(monkeypatch):
    m = mod()
    monkeypatch.setattr(m, "rendered_matrices", lambda: frozenset({"aws-targets"}))
    (source,) = m.COLLECTOR.second_sources()
    assert (source.matrix, source.header_cell) == ("aws-targets", "Target")
    assert set(source.names()) == set(TARGET_KEYS)


@pytest.mark.unit
def test_the_terraform_second_source_reads_the_module_directories(monkeypatch):
    m = mod()
    monkeypatch.setattr(
        m, "rendered_matrices", lambda: frozenset({"aws-terraform-modules"})
    )
    (source,) = m.COLLECTOR.second_sources()
    assert (source.matrix, source.header_cell) == ("aws-terraform-modules", "Module")
    assert set(source.names()) == set(TARGET_KEYS)


# ---------------------------------------------------------------------------
# No reader starts a process
# ---------------------------------------------------------------------------


def refuse_processes(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a reader started a process")

    monkeypatch.setattr(subprocess, "Popen", refuse)
    for name in (
        "system",
        "popen",
        "posix_spawn",
        "posix_spawnp",
        "fork",
        "forkpty",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
    ):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, refuse)


@pytest.mark.unit
def test_the_readers_start_no_process(lab, monkeypatch):
    assert collect(lab)  # the script and the model are imported before the guard
    refuse_processes(monkeypatch)
    assert collect(lab)
    assert collect(REPO_ROOT)


@pytest.mark.unit
def test_the_readers_find_nothing_to_run_on_a_path_of_stubs(lab, monkeypatch, tmp_path):
    """The desk puts stubs that log their arguments first on PATH; none may be called."""
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    log = tmp_path / "stub-calls.log"
    for name in ("aws", "docker", "terraform", "cdk", "npm", "node", "curl", "git"):
        stub = stubs / name
        stub.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\nexit 1\n')
        stub.chmod(0o755)
    monkeypatch.setenv("PATH", f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}")
    assert collect(lab)
    assert not log.exists() or log.read_text(encoding="utf-8") == ""


# ---------------------------------------------------------------------------
# The scanner cells are the install routes' answer, never a copy of their rules
# ---------------------------------------------------------------------------


def image_availability(routes, arch, stage, regs=None):
    pair_arch = {"arm64": "arm64", "x86_64": "amd64"}[arch]
    env = routes.Env(
        "linux",
        pair_arch,
        routes.RunMode.container,
        routes.Provision("image", image_stage=stage, tools=routes.ALL_TOOLS),
    )
    return routes.scanners_for(env, regs)


@pytest.mark.unit
def test_the_scanner_cells_are_what_the_install_routes_say_for_each_image():
    routes = _script("_install_routes")
    matrices = mod().collect_matrices(REPO_ROOT)
    shapes = {
        "agentcore": ("arm64", "non-root"),
        "fargate": ("x86_64", "non-root"),
        "codecommit-gate": ("x86_64", "ci"),
        "codepipeline-executor": ("x86_64", "ci"),
        "ash-image-pipeline": ("arm64", "ci"),
    }
    for key, (arch, stage) in shapes.items():
        availability = image_availability(routes, arch, stage)
        names = routes.scanner_names(availability)
        assert cell(matrices, "aws-targets", key, "scanner_set") == (
            routes.scanner_set_cell(availability)
        )
        assert cell(matrices, "aws-targets", key, "builtin_scanners") == (
            ", ".join(names.builtin)
        )
        assert cell(matrices, "aws-targets", key, "alpha_scanners") == (
            ", ".join(names.alpha)
        )


@pytest.mark.unit
def test_the_scanner_set_cell_comes_from_the_install_routes_function(monkeypatch):
    routes = _script("_install_routes")
    monkeypatch.setattr(
        routes, "scanner_set_cell", lambda availability: "3 of 17 built-in"
    )
    matrices = mod().collect_matrices(REPO_ROOT)
    for key in TARGET_KEYS:
        assert cell(matrices, "aws-targets", key, "scanner_set") == "3 of 17 built-in"


def docs_checks():
    """scripts/docs_checks.py, loaded by path under the name the collectors share."""
    import importlib.util

    name = "_ash_docs_checks"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / "docs_checks.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def scanner_page(tmp_path, builtin, alpha):
    page = tmp_path / "docs" / "targets.md"
    page.parent.mkdir(parents=True, exist_ok=True)
    page.write_text(
        "| Target | Built-in scanners | Alpha scanners |\n"
        "|---|---|---|\n"
        f"| agentcore | {builtin} | {alpha} |\n",
        encoding="utf-8",
    )
    return page


@pytest.mark.unit
def test_the_scanner_name_columns_pass_the_docs_check_and_a_planted_name_does_not(
    tmp_path,
):
    checks = docs_checks()
    matrices = mod().collect_matrices(REPO_ROOT)
    row = rows_of(matrices, "aws-targets")["agentcore"]
    builtin, alpha = row.cells["builtin_scanners"], row.cells["alpha_scanners"]
    assert (
        checks.check_scanner_names([scanner_page(tmp_path, builtin, alpha)], tmp_path)
        == []
    )
    planted = scanner_page(tmp_path, f"{builtin}, `gitleakz`", alpha)
    findings = checks.check_scanner_names([planted], tmp_path)
    assert any("gitleakz" in str(finding) for finding in findings), findings


@pytest.mark.unit
def test_the_real_collector_runs_end_to_end_through_the_generator_protocol():
    m, s = mod(), model()
    matrices = m.COLLECTOR.collect(s.CollectContext(docs_root=REPO_ROOT))
    assert {matrix.name for matrix in matrices} == set(m.MATRIX_NAMES)


@pytest.mark.unit
def test_the_real_scanner_cells_start_no_process(monkeypatch):
    m = mod()
    assert m.collect_matrices(REPO_ROOT)  # every lazy import is made before the guard
    refuse_processes(monkeypatch)
    assert m.collect_matrices(REPO_ROOT)
