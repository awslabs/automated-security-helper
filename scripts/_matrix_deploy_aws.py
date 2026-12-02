# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The AWS deploy-target matrices: what each target is, runs on and takes.

``deploy/`` ships five targets, each as a CDK stack with a committed CloudFormation
template and as a Terraform module, and a CDK Pipelines construct. This module reads
those files, and nothing else, into nine matrices:

* ``aws-targets``: one row for each target, the stack and the module that deploy it,
  with the compute it runs on, the architecture its image is built for, the scanners
  that image carries and what is recorded about deploying it.
* ``aws-cdk-templates``: what each committed template declares (the image build, the
  Lambda sizing, the shard count, the pipeline source, the parameters only that target
  takes) and whether the template fits in a request.
* ``aws-terraform-modules``: the same targets, read from the Terraform modules.
* ``aws-variable-contract``: which module declares a variable under each shared name.
* ``where-cdk-and-terraform-differ``: the four known differences between the two
  implementations, each shown only while the two sides still disagree.
* ``aws-target-limits``: limits the repository's documents state, each checked against
  the file it comes from.
* ``cdk-construct``, ``cdk-construct-properties`` and ``cdk-install-modes``: the CDK
  Pipelines construct.

Nothing here deploys anything, calls AWS or starts a process. The scanner cells are the
one place another script answers: ``scripts/_install_routes.py`` says which scanners an
image provides, and this module asks it and never restates its rules.

What keeps a cell from drifting
-------------------------------
* A cell is read from the file it describes. Where a cell needs a word the file does not
  hold (``Bedrock AgentCore runtime`` for an ``AWS::BedrockAgentCore::Runtime``), the word
  sits in a table in this module, and a resource, a provider or a launch type the table
  has no word for is refused by name.
* Totality. The stack ids the CDK app creates, the template files and the Terraform
  module directories must each be exactly the registered targets; every CloudFormation
  parameter must be in the variable contract; every member of the install-mode
  enumeration must be registered. The first miss is a refusal that names the thing, so a
  target added to ``deploy/`` fails the generator until it has a row.
* Cross-checks. The architecture an ECS task definition or a container Lambda function
  declares must be the architecture the image in the same template is built for.
* Cited facts. A sentence that states what a document says (that no image is published,
  that two deployments confirmed the AgentCore template) is stored with the words of the
  source that make it true. ``check_cited`` finds those words, with line breaks and
  indentation ignored, and refuses the sentence when they are gone, naming it.

Limits
------
* The scanner cells describe an image. A target that builds several images shows a
  scanner as available only when every one of them provides it, and for the images
  checked today the answer does not depend on the architecture or the stage.
* A template's launch is classified by the size of the committed file against the
  request limit in CloudFormation's quotas, https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html:
  a template body in a request is at most 51,200 bytes, and a template in an S3 object
  at most 1 MB.
* What is deployed in any account is not read. The evidence cells repeat what the
  READMEs say and nothing more.
* The construct's scanner set is not measured: it depends on the build image and the
  install mode a pipeline picks, and nothing in the repository records the result.
"""

from __future__ import annotations

import ast
import contextlib
import importlib
import importlib.util
import json
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from _support_model import (
    DOCS,
    NAME,
    README,
    STATE,
    VALUE,
    CollectContext,
    Column,
    Matrix,
    ModelError,
    Row,
    SecondSource,
)

# --- where the files are --------------------------------------------------------------

CDK_APP = "deploy/cdk/bin/ash.ts"
CDK_TEMPLATES = "deploy/cdk/templates"
TERRAFORM_MODULES = "deploy/terraform/modules"
CONSTRUCT_PACKAGE = "deploy/cdk-constructs/package.json"
CONSTRUCT_SOURCE = "deploy/cdk-constructs/src/ash-scan-step.ts"
CONSTRUCT_TYPES = "deploy/cdk-constructs/src/types.ts"

#: CloudFormation accepts a template body of at most this many bytes in a request. A
#: larger template is uploaded to S3 and launched from its URL. The number is cited to
#: deploy/cdk/README.md ("inline-template-limit" in CITED), and ``_check_registry``
#: refuses a value that differs from the one that sentence states.
INLINE_TEMPLATE_BYTES = 51_200
QUOTAS_URL = (
    "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/"
    "cloudformation-limits.html"
)

# --- the registry ---------------------------------------------------------------------


@dataclass(frozen=True)
class Target:
    """One deployment target: the Terraform module (the row key) and the CDK stack."""

    key: str
    stack: str


#: The targets, in the order the tables list them. Every stack id the CDK app creates,
#: every template file and every Terraform module is one of these, or the collector
#: refuses (see ``_check_totality``).
TARGETS = (
    Target("ash-image-pipeline", "AshImagePipeline"),
    Target("agentcore", "AshAgentCore"),
    Target("fargate", "AshFargate"),
    Target("codecommit-gate", "AshCodeCommitGate"),
    Target("codepipeline-executor", "AshDistributedPipeline"),
)

#: The shared names are every CloudFormation parameter any template declares, and the
#: ``ShardCount`` template output. The Terraform variable that takes a name's place is
#: the name in snake case, except where the modules spell it differently: those are
#: listed here, with None for a setting no module takes. A parameter whose snake-case
#: variable no module declares, and that is not listed, is refused by name, so a new
#: parameter has to be matched to its variable (or to None) in the change that adds it.
VARIABLE_OF: Mapping[str, str | None] = {
    "AshImageTag": "image_tag",
    "McpIngressCidr": "ingress_cidr_blocks",
    "ApprovalGate": "manage_approval_state",
    "ChangedFilesOnly": None,
    "CodeCommitRepositoryArn": "codecommit_repository_arn",
}
SHARD_PARAMETER = "ShardCount"

#: The words a resource kind gets in the compute cell, in the order they are listed.
WORKLOAD_WORDS = {
    "agentcore": "Bedrock AgentCore runtime",
    "fargate": "ECS service on Fargate",
    "lambda": "container Lambda function",
    "pipeline": "CodePipeline pipeline of CodeBuild jobs",
}
IMAGE_ONLY = "image build only"

#: The words a CodePipeline source action's provider gets.
SOURCE_WORDS = {"S3": "S3 object", "CodeCommit": "CodeCommit repository"}

#: The Dockerfile stages the install routes judge an image for.
IMAGE_STAGES = ("ci", "non-root")

_ENVIRONMENT_ARCHITECTURE = {"ARM_CONTAINER": "arm64", "LINUX_CONTAINER": "x86_64"}
_PLATFORM_ARCHITECTURE = {"arm64": "arm64", "amd64": "x86_64"}
_ECS_ARCHITECTURE = {"ARM64": "arm64", "X86_64": "x86_64"}
_LAMBDA_ARCHITECTURE = {"arm64": "arm64", "x86_64": "x86_64"}

#: The CDK construct's peer dependencies, as the column each one fills.
PEER_COLUMNS = {"aws-cdk-lib": "cdk_lib", "constructs": "constructs"}
CONSTRUCT_KEY = "ash-scan-step"
CONSTRUCT_CLASS = "ASHScanStep"
CONSTRUCT_PROPS = "ASHScanStepProps"
INSTALL_MODE_ENUM = "ASHInstallMode"
NOT_MEASURED = "not measured"
NOT_DECLARED = "not declared"
DESCRIBED = "described in words"
NO_DEPLOYMENT = "no deployment recorded"
NOT_PUBLISHED = "not published (private package)"

MATRIX_NAMES = (
    "aws-targets",
    "aws-cdk-templates",
    "aws-terraform-modules",
    "aws-variable-contract",
    "where-cdk-and-terraform-differ",
    "aws-target-limits",
    "cdk-construct",
    "cdk-construct-properties",
    "cdk-install-modes",
)

# --- cited facts ----------------------------------------------------------------------


@dataclass(frozen=True)
class Cited:
    """A sentence a table shows, with the words of its source that make it true.

    ``kind`` is where the sentence is shown: ``distribution`` (the image cell of every
    target), ``evidence`` (the evidence cell of the targets in ``applies_to``),
    ``limit`` (a row of the limits table), ``mode`` (the install-mode row named in
    ``applies_to``) or ``constant`` (shown nowhere: it is the source of a number this
    module holds, and ``_check_registry`` refuses a number that differs from it).
    ``needles`` are phrases ``path`` must still contain.
    """

    key: str
    kind: str
    text: str
    path: str
    needles: tuple[str, ...]
    applies_to: tuple[str, ...] = ()


CITED = (
    Cited(
        key="distribution",
        kind="distribution",
        text="no published image; every target builds it in your account",
        path="deploy/README.md",
        needles=(
            "Every target builds the ASH container image into your own ECR repository.",
            "them pull a prebuilt image, because there is no public one to pull",
        ),
    ),
    Cited(
        key="inline-template-limit",
        kind="constant",
        text=(
            "CloudFormation caps a template body in a request at 51,200 bytes, and a "
            "template read from a URL at 1 MB"
        ),
        path="deploy/cdk/README.md",
        needles=(
            (
                "CloudFormation caps an inline `aws cloudformation create-stack "
                "--template-body` at **51,200 bytes**"
            ),
            "Upload those to a bucket and launch by URL, where the ceiling is 1 MB.",
        ),
    ),
    Cited(
        key="agentcore-evidence",
        kind="evidence",
        text="confirmed by two deployments of the committed template",
        path="deploy/cdk/README.md",
        needles=(
            "Two AgentCore deployments have since closed the first two items",
            "The deployed template was byte-identical to the committed",
        ),
        applies_to=("agentcore",),
    ),
    Cited(
        key="image-built-and-deployed",
        kind="evidence",
        text="image built and deployed",
        path="deploy/cdk/README.md",
        needles=(
            "have been built and deployed for AgentCore, Fargate and the CodeCommit gate",
        ),
        applies_to=("fargate", "codecommit-gate"),
    ),
    Cited(
        key="agentcore-arm64-only",
        kind="limit",
        text=(
            "AgentCore Runtime accepts an arm64 image only, so this target runs on "
            "arm64 and nowhere else."
        ),
        path="deploy/cdk/lib/ash-agentcore-stack.ts",
        needles=(
            "ARM64 is required, not chosen.",
            "AgentCore rejects an x86_64 image.",
        ),
        applies_to=("agentcore",),
    ),
    Cited(
        key="rebuild-not-rolled-out",
        kind="limit",
        text=(
            "A scheduled image rebuild moves the image tag in the container registry "
            "and does not reach a running workload; rolling the new image in is a "
            "separate step."
        ),
        path="deploy/cdk/README.md",
        needles=(
            "It does not, on any target.",
            (
                "AgentCore pins a runtime version at create time, ECS does not "
                "redeploy on a tag change, and Lambda resolves the image at update "
                "time."
            ),
        ),
        applies_to=("agentcore", "fargate", "codecommit-gate"),
    ),
    Cited(
        key="gate-lambda-ceiling",
        kind="limit",
        text=(
            "The gate runs in one Lambda invocation of at most 900 seconds, so a "
            "repository whose clone and scan take longer cannot be gated this way."
        ),
        path="deploy/cdk/README.md",
        needles=("The Lambda gate is bounded by Lambda.", "900 seconds is the"),
        applies_to=("codecommit-gate",),
    ),
    Cited(
        key="install-mode-pip",
        kind="mode",
        text="the ASH git repository, installed with pip into the build image's Python environment",
        path=CONSTRUCT_TYPES,
        needles=(
            "Install from the ASH git repository with `pip`.",
            "into the build image's Python",
        ),
        applies_to=("pip",),
    ),
    Cited(
        key="install-mode-uvx",
        kind="mode",
        text=(
            "nothing ahead of the scan; ASH runs through uvx, which resolves the "
            "repository into a throwaway environment on each invocation"
        ),
        path=CONSTRUCT_TYPES,
        needles=(
            "Run ASH through `uvx`, which resolves the repository into a throwaway",
            "Nothing is installed ahead of the scan",
        ),
        applies_to=("uvx",),
    ),
    Cited(
        key="install-mode-preinstalled",
        kind="mode",
        text="nothing; the build image already provides an ASH executable on its PATH",
        path=CONSTRUCT_TYPES,
        needles=(
            "Emit no install commands at all, because the build image already provides",
        ),
        applies_to=("preinstalled",),
    ),
)


def _flat(text: str) -> str:
    """``text`` with every run of white space, line breaks included, as one space."""
    return " ".join(text.split())


def check_cited(root: Path) -> None:
    """Refuse a cited sentence whose source no longer says it.

    Every refusal names the sentence's key and the file, so a document that was
    reworded fails the generator at the sentence it changed.
    """
    root = Path(root)
    problems = []
    for fact in CITED:
        try:
            text = (root / fact.path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            reason = getattr(error, "strerror", None) or type(error).__name__
            problems.append(
                f"cited fact {fact.key!r}: {fact.path} cannot be read ({reason})"
            )
            continue
        flat = _flat(text)
        problems += [
            f"cited fact {fact.key!r}: {fact.path} no longer says {needle!r}, so "
            f"{fact.text!r} is not supported"
            for needle in fact.needles
            if _flat(needle) not in flat
        ]
    if problems:
        raise ModelError("; ".join(problems))


def _fact(key: str) -> Cited:
    for fact in CITED:
        if fact.key == key:
            return fact
    raise ModelError(f"no cited fact has the key {key!r}")


def _check_registry() -> None:
    """Refuse a registry that contradicts itself, before any file is read."""
    keys = [fact.key for fact in CITED]
    problems = [
        f"two cited facts have the key {k!r}"
        for k in sorted(set(keys))
        if keys.count(k) > 1
    ]
    targets = {target.key for target in TARGETS}
    for fact in CITED:
        if fact.kind not in ("distribution", "evidence", "limit", "mode", "constant"):
            problems.append(
                f"cited fact {fact.key!r} has the unknown kind {fact.kind!r}"
            )
        if fact.kind in ("evidence", "limit"):
            unknown = sorted(set(fact.applies_to) - targets)
            if unknown or not fact.applies_to:
                problems.append(
                    f"cited fact {fact.key!r} applies to {unknown or 'no target'}, "
                    "which is not a registered target"
                )
    limit = next((f for f in CITED if f.key == "inline-template-limit"), None)
    stated = " ".join(limit.needles) if limit else ""
    if f"{INLINE_TEMPLATE_BYTES:,} bytes" not in stated:
        problems.append(
            "cited fact 'inline-template-limit' does not state the "
            f"{INLINE_TEMPLATE_BYTES:,} bytes that INLINE_TEMPLATE_BYTES holds"
        )
    for target in TARGETS:
        texts = [
            f.key for f in CITED if f.kind == "evidence" and target.key in f.applies_to
        ]
        if len(texts) > 1:
            problems.append(f"{target.key}: two evidence facts apply to it ({texts})")
    if problems:
        raise ModelError("; ".join(problems))


# --- words ----------------------------------------------------------------------------


def _kebab(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", name).lower()


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()


def _and(items: Sequence[str]) -> str:
    return " and ".join(items)


def _list_words(items: Sequence[str]) -> str:
    """``a``, ``a and b``, or ``a, b, and c``."""
    if len(items) <= 2:
        return " and ".join(items)
    return f"{', '.join(items[:-1])}, and {items[-1]}"


def _code_list(items: Sequence[str]) -> str:
    return ", ".join(f"`{item}`" for item in items)


_VERSION = r"[0-9]+(?:\.[0-9]+)*"


def version_words(spec: str) -> str:
    """A version constraint in words, because a table cell may not hold a comparison sign.

    ``>= 1.5.0`` is ``1.5.0 or later``; Terraform's ``~> 6.62`` is ``6.62 or later, below
    7.0``; npm's ``^2.273.0`` is ``2.273.0 or later, below 3.0.0``. A constraint with
    another shape, or a caret on a ``0.x`` version, whose meaning is not the same, is
    refused rather than guessed.
    """
    text = str(spec).strip()
    found = re.fullmatch(rf">=\s*({_VERSION})", text)
    if found:
        return f"{found.group(1)} or later"
    found = re.fullmatch(rf"~>\s*({_VERSION})", text)
    if found:
        parts = [int(part) for part in found.group(1).split(".")]
        if len(parts) >= 2:
            upper = [*parts[:-2], parts[-2] + 1, 0]
            return f"{found.group(1)} or later, below {'.'.join(map(str, upper))}"
    found = re.fullmatch(rf"\^({_VERSION})", text)
    if found:
        major = int(found.group(1).split(".")[0])
        if major >= 1:
            return f"{found.group(1)} or later, below {major + 1}.0.0"
    raise ModelError(
        f"the version constraint {spec!r} has no wording: the collector words "
        "'>= X', '~> X.Y' and '^X' with a major version of 1 or more"
    )


def launch_words(size: int) -> str:
    """How a template of ``size`` bytes can be launched from a script."""
    if size <= INLINE_TEMPLATE_BYTES:
        return "template body or URL"
    return "template URL only"


# --- one CloudFormation template -------------------------------------------------------


@dataclass(frozen=True)
class Build:
    """A CodeBuild project that builds the ASH image."""

    resource: str
    architecture: str
    stages: tuple[str, ...]
    image: str
    environment: str


@dataclass(frozen=True)
class TemplateFacts:
    """What one template declares, as far as the matrices need it."""

    stack: str
    description: str
    size: int
    parameters: tuple[str, ...]
    parameter_defaults: Mapping[str, Any]
    workloads: tuple[str, ...]
    builds: tuple[Build, ...]
    lambda_sizing: str | None
    shards: int | None
    pipeline_sources: tuple[str, ...]


_HOLE = "{ref}"
_TARGET_STAGE = re.compile(r"--target\s+([A-Za-z][A-Za-z0-9-]*)")


def _flatten(node: Any) -> str:
    """The text of a buildspec: its strings joined, a value known only at deploy time a hole."""
    if isinstance(node, str):
        return node
    if isinstance(node, dict) and len(node) == 1:
        function, argument = next(iter(node.items()))
        if (
            function == "Fn::Join"
            and isinstance(argument, list)
            and len(argument) == 2
            and isinstance(argument[1], list)
        ):
            return str(argument[0]).join(_flatten(part) for part in argument[1])
        if function == "Fn::Sub":
            text = argument[0] if isinstance(argument, list) and argument else argument
            if isinstance(text, str):
                return text
    return _HOLE


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _image_build(stack: str, name: str, props: Mapping[str, Any]) -> Build | None:
    """The image build a CodeBuild project is, or None for a project that builds none.

    A project builds the ASH image when it sets ``ASH_BUILD_PLATFORM``. Its architecture
    is the one its environment type runs, and the platform variable must say the same.
    """
    environment = props.get("Environment")
    if not isinstance(environment, dict):
        return None
    variables = environment.get("EnvironmentVariables") or []
    platform = next(
        (
            variable
            for variable in variables
            if isinstance(variable, dict)
            and variable.get("Name") == "ASH_BUILD_PLATFORM"
        ),
        None,
    )
    if platform is None:
        return None
    kind = environment.get("Type")
    architecture = (
        _ENVIRONMENT_ARCHITECTURE.get(kind) if isinstance(kind, str) else None
    )
    if architecture is None:
        raise ModelError(
            f"{stack}: the image build {name} runs on the CodeBuild environment type "
            f"{kind!r}, which has no architecture the collector reads (it reads "
            f"{', '.join(sorted(_ENVIRONMENT_ARCHITECTURE))})"
        )
    value = platform.get("Value")
    if not isinstance(value, str) or _PLATFORM_ARCHITECTURE.get(value) != architecture:
        raise ModelError(
            f"{stack}: the image build {name} sets ASH_BUILD_PLATFORM to {value!r}, "
            f"but its environment type {kind} runs {architecture}"
        )
    image = environment.get("Image")
    compute = environment.get("ComputeType")
    privileged = environment.get("PrivilegedMode")
    timeout = props.get("TimeoutInMinutes")
    if not (isinstance(image, str) and image and isinstance(compute, str) and compute):
        raise ModelError(
            f"{stack}: the image build {name} does not give its Image and ComputeType "
            "as plain strings"
        )
    if not isinstance(privileged, bool) or not _is_int(timeout):
        raise ModelError(
            f"{stack}: the image build {name} does not state PrivilegedMode as a "
            "boolean and TimeoutInMinutes as a number"
        )
    source = props.get("Source")
    spec = source.get("BuildSpec") if isinstance(source, dict) else None
    stages = tuple(sorted(set(_TARGET_STAGE.findall(_flatten(spec)))))
    if not stages:
        raise ModelError(
            f"{stack}: the image build {name} has no --target stage in its buildspec"
        )
    unknown = [stage for stage in stages if stage not in IMAGE_STAGES]
    if unknown:
        raise ModelError(
            f"{stack}: the image build {name} builds the stage {unknown[0]!r}, and the "
            f"install routes judge only {_and(IMAGE_STAGES)} images"
        )
    mode = "privileged" if privileged else "unprivileged"
    return Build(
        resource=name,
        architecture=architecture,
        stages=stages,
        image=image,
        environment=f"`{image}` on {compute}, {mode}, {timeout} minutes",
    )


def _pipeline_sources(stack: str, name: str, props: Mapping[str, Any]) -> set[str]:
    words = set()
    for stage in props.get("Stages") or []:
        for action in stage.get("Actions") or [] if isinstance(stage, dict) else []:
            kind = action.get("ActionTypeId") if isinstance(action, dict) else None
            if not isinstance(kind, dict) or kind.get("Category") != "Source":
                continue
            provider = kind.get("Provider")
            if provider not in SOURCE_WORDS:
                raise ModelError(
                    f"{stack}: the pipeline {name} reads its source from a "
                    f"{provider!r} action, and the collector has words for "
                    f"{', '.join(sorted(SOURCE_WORDS))} only"
                )
            words.add(SOURCE_WORDS[provider])
    return words


def _check_ecs(
    stack: str, name: str, props: Mapping[str, Any], images: set[str]
) -> None:
    platform = props.get("RuntimePlatform")
    declared = platform.get("CpuArchitecture") if isinstance(platform, dict) else None
    architecture = (
        _ECS_ARCHITECTURE.get(declared) if isinstance(declared, str) else None
    )
    if architecture is None:
        raise ModelError(
            f"{stack}: the task definition {name} declares the CpuArchitecture "
            f"{declared!r}, and the collector reads {', '.join(sorted(_ECS_ARCHITECTURE))}"
        )
    if architecture not in images:
        raise ModelError(
            f"{stack}: the task definition {name} runs {declared}, but the image is "
            f"built for {_and(sorted(images))}"
        )


def _container_function(
    stack: str, name: str, props: Mapping[str, Any], images: set[str]
) -> str:
    """The sizing cell of a container Lambda function, once its architecture is checked."""
    declared = props.get("Architectures")
    if declared is None:
        declared = ["x86_64"]
    if not (
        isinstance(declared, list)
        and len(declared) == 1
        and declared[0] in _LAMBDA_ARCHITECTURE
    ):
        raise ModelError(
            f"{stack}: the function {name} declares the Architectures {declared!r}, "
            "and the collector reads one of arm64 or x86_64"
        )
    if _LAMBDA_ARCHITECTURE[declared[0]] not in images:
        raise ModelError(
            f"{stack}: the container function {name} runs {declared[0]}, but the image "
            f"is built for {_and(sorted(images))}"
        )
    storage = props.get("EphemeralStorage")
    sizes = {
        "MemorySize": props.get("MemorySize"),
        "Timeout": props.get("Timeout"),
        "EphemeralStorage Size": storage.get("Size")
        if isinstance(storage, dict)
        else None,
    }
    for label, value in sizes.items():
        if not _is_int(value):
            raise ModelError(
                f"{stack}: the container function {name} declares no whole-number {label}"
            )
    return (
        f"{sizes['MemorySize']} MB memory, {sizes['Timeout']} s timeout, "
        f"{sizes['EphemeralStorage Size']} MB ephemeral storage"
    )


def _shard_count(stack: str, data: Mapping[str, Any]) -> int:
    outputs = data.get("Outputs")
    entry = outputs.get("ShardCount") if isinstance(outputs, dict) else None
    value = entry.get("Value") if isinstance(entry, dict) else None
    if _is_int(value):
        return int(value)
    if isinstance(value, str) and value.isdigit():
        return int(value)
    raise ModelError(
        f"{stack}: the template has a pipeline but no ShardCount output with a whole "
        f"number as its value (it reads {value!r})"
    )


def _build_order(build: Build) -> tuple[str, str]:
    return build.architecture, build.resource


def template_facts(stack: str, data: Any, size: int) -> TemplateFacts:
    """What one parsed CloudFormation template declares; ``stack`` names it in a refusal."""
    if not isinstance(data, dict):
        raise ModelError(f"{stack}: the template is not a JSON object")
    description = data.get("Description")
    if not isinstance(description, str) or not description.strip():
        raise ModelError(f"{stack}: the template has no Description")
    resources = data.get("Resources")
    parameters = data.get("Parameters", {})
    if not isinstance(resources, dict) or not isinstance(parameters, dict):
        raise ModelError(f"{stack}: Resources and Parameters must be objects")

    builds: list[Build] = []
    found: set[str] = set()
    tasks: list[tuple[str, Mapping[str, Any]]] = []
    functions: list[tuple[str, Mapping[str, Any]]] = []
    sources: set[str] = set()
    for name, resource in resources.items():
        if not isinstance(resource, dict):
            raise ModelError(f"{stack}: the resource {name} is not an object")
        kind = resource.get("Type")
        props = resource.get("Properties") or {}
        if not isinstance(props, dict):
            raise ModelError(f"{stack}: the Properties of {name} are not an object")
        if kind == "AWS::CodeBuild::Project":
            build = _image_build(stack, name, props)
            if build is not None:
                builds.append(build)
        elif kind == "AWS::BedrockAgentCore::Runtime":
            found.add("agentcore")
        elif kind == "AWS::ECS::Service":
            if props.get("LaunchType") != "FARGATE":
                raise ModelError(
                    f"{stack}: the ECS service {name} has the LaunchType "
                    f"{props.get('LaunchType')!r}, and the collector reads Fargate "
                    "services only"
                )
            found.add("fargate")
        elif kind == "AWS::ECS::TaskDefinition":
            tasks.append((name, props))
        elif kind == "AWS::Lambda::Function" and props.get("PackageType") == "Image":
            found.add("lambda")
            functions.append((name, props))
        elif kind == "AWS::CodePipeline::Pipeline":
            found.add("pipeline")
            sources |= _pipeline_sources(stack, name, props)
    if not builds:
        raise ModelError(
            f"{stack}: no CodeBuild project sets ASH_BUILD_PLATFORM, so the template "
            "builds no image the collector can read"
        )
    images = {build.architecture for build in builds}
    for name, props in tasks:
        _check_ecs(stack, name, props, images)
    sizings = [_container_function(stack, n, p, images) for n, p in functions]
    return TemplateFacts(
        stack=stack,
        description=description,
        size=size,
        parameters=tuple(sorted(parameters)),
        parameter_defaults={
            name: spec.get("Default")
            for name, spec in parameters.items()
            if isinstance(spec, dict)
        },
        workloads=tuple(word for key, word in WORKLOAD_WORDS.items() if key in found),
        builds=tuple(sorted(builds, key=_build_order)),
        lambda_sizing="; ".join(dict.fromkeys(sizings)) or None,
        shards=_shard_count(stack, data) if "pipeline" in found else None,
        pipeline_sources=tuple(sorted(sources)),
    )


# --- the CDK app and the templates ------------------------------------------------------

_STACK_ID = re.compile(r"""new\s+\w+\(\s*app\s*,\s*['"]([A-Za-z][A-Za-z0-9]*)['"]""")


def _read_text(root: Path, relative: str) -> str:
    try:
        return (Path(root) / relative).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        reason = getattr(error, "strerror", None) or type(error).__name__
        raise ModelError(f"{relative} cannot be read ({reason})") from error


def _without_ts_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"(?m)^\s*//.*$", "", text)


def _stack_ids(root: Path) -> list[str]:
    return _STACK_ID.findall(_without_ts_comments(_read_text(root, CDK_APP)))


def stack_names(root: Path) -> dict[str, str]:
    """Each stack id the CDK app creates, by the name the tables use for its target.

    A registered stack id is its target's key; an id nobody registered keeps its own
    name in kebab case, so it shows up in a comparison instead of vanishing from it.
    """
    by_stack = {target.stack: target.key for target in TARGETS}
    return {
        by_stack.get(stack, _kebab(stack)): f"the stack id {stack} in {CDK_APP}"
        for stack in _stack_ids(root)
    }


def module_names(root: Path) -> dict[str, str]:
    """Each Terraform module directory that holds a variables.tf, by its name."""
    base = Path(root) / TERRAFORM_MODULES
    found = {}
    if base.is_dir():
        for child in sorted(base.iterdir()):
            if child.is_dir() and (child / "variables.tf").is_file():
                found[child.name] = f"the directory {TERRAFORM_MODULES}/{child.name}"
    return found


def _template_stems(root: Path) -> list[str]:
    base = Path(root) / CDK_TEMPLATES
    if not base.is_dir():
        return []
    return sorted(
        path.name.removesuffix(".template.json")
        for path in base.glob("*.template.json")
    )


def _check_totality(root: Path) -> None:
    """Refuse a template, a stack id or a module that no target covers, and the reverse."""
    registered = {target.stack: target.key for target in TARGETS}
    templates = set(_template_stems(root))
    app = set(_stack_ids(root))
    problems = []
    for stack in sorted(templates | app | set(registered)):
        if stack not in registered:
            where = []
            if stack in app:
                where.append(f"{CDK_APP} creates it")
            if stack in templates:
                where.append(f"{CDK_TEMPLATES}/{stack}.template.json exists")
            problems.append(
                f"{stack}: {' and '.join(where)}, but no row of the collector covers "
                "it; add it to TARGETS"
            )
            continue
        if stack not in templates:
            problems.append(
                f"{stack}: it is registered, but {CDK_TEMPLATES}/{stack}.template.json "
                "does not exist"
            )
        if stack not in app:
            problems.append(
                f"{stack}: it is registered, but {CDK_APP} never creates it"
            )
    keys = {target.key for target in TARGETS}
    modules = set(module_names(root))
    for name in sorted(modules | keys):
        if name not in keys:
            problems.append(
                f"{name}: {TERRAFORM_MODULES}/{name} declares variables, but no row of "
                "the collector covers it; add it to TARGETS"
            )
        elif name not in modules:
            problems.append(
                f"{name}: it is registered, but {TERRAFORM_MODULES}/{name}/variables.tf "
                "does not exist"
            )
    if problems:
        raise ModelError("; ".join(problems))


def _read_templates(root: Path) -> dict[str, TemplateFacts]:
    facts = {}
    for target in TARGETS:
        relative = f"{CDK_TEMPLATES}/{target.stack}.template.json"
        path = Path(root) / relative
        try:
            data = json.loads(_read_text(root, relative))
            size = path.stat().st_size
        except (ValueError, OSError) as error:
            raise ModelError(f"{relative} cannot be read as JSON ({error})") from error
        facts[target.key] = template_facts(target.stack, data, size)
    return facts


# --- one Terraform module ---------------------------------------------------------------


@dataclass(frozen=True)
class ModuleFacts:
    """What one Terraform module declares, as far as the matrices need it."""

    name: str
    terraform_version: str
    aws_provider: str
    variables: frozenset[str]
    defaults: Mapping[str, Any]
    architecture: str
    architecture_variable: str | None
    shards: str
    pipeline_sources: tuple[str, ...]
    x86_images: frozenset[str]


@contextlib.contextmanager
def _scripts_on_path() -> Iterator[None]:
    """Have scripts/ on ``sys.path`` while sibling scripts load, then leave it as found."""
    added = str(_SCRIPTS) not in sys.path
    if added:
        sys.path.insert(0, str(_SCRIPTS))
    try:
        yield
    finally:
        if added:
            with contextlib.suppress(ValueError):
                sys.path.remove(str(_SCRIPTS))


def _docs_checks():
    """scripts/docs_checks.py, loaded by path once and shared by its registered name."""
    name = "_ash_docs_checks"
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, _SCRIPTS / "docs_checks.py")
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {_SCRIPTS / 'docs_checks.py'}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def _without_hcl_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"(?m)^\s*(?:#|//).*$", "", text)


def _only_value(name: str, what: str, values: set[str]) -> str:
    if len(values) != 1:
        raise ModelError(
            f"module {name}: expected one {what} in its .tf files, found {len(values)}"
        )
    return next(iter(values))


def _architecture_cell(
    name: str, variables: Mapping[str, Any], text: str, checks: Any
) -> tuple[str, str | None]:
    """The module's architecture variable, as a cell, and the variable's name."""
    chosen = sorted(
        variable for variable in variables if "architecture" in variable.lower()
    )
    if not chosen:
        return "none", None
    if len(chosen) > 1:
        raise ModelError(
            f"module {name} declares {len(chosen)} variables whose names contain "
            f"architecture ({', '.join(chosen)}), and the collector reads one"
        )
    variable = chosen[0]
    found = re.search(
        rf"contains\(\s*\[(?P<items>[^\]]*)\]\s*,\s*var\.{re.escape(variable)}\s*\)",
        text,
    )
    allowed = re.findall(r'"([^"]+)"', found.group("items")) if found else []
    if not allowed:
        raise ModelError(
            f"module {name}: the allowed values of {variable} cannot be read; the "
            f"collector reads them from a contains([...], var.{variable}) validation"
        )
    default = variables[variable]
    if default is checks.REQUIRED or default is checks.COMPUTED:
        raise ModelError(f"module {name}: {variable} has no literal default to show")
    if default not in allowed:
        raise ModelError(
            f"module {name}: the default of {variable} ({default!r}) is not one of its "
            f"allowed values ({', '.join(allowed)})"
        )
    return (
        f"`{variable}` (default `{default}`; one of {_code_list(allowed)})",
        variable,
    )


def _shard_cell(name: str, variables: Mapping[str, Any], text: str) -> str:
    if "shard_count" not in variables:
        return "none"
    default = variables["shard_count"]
    bounds = re.search(
        r"var\.shard_count\s*>=\s*(\d+)\s*&&\s*var\.shard_count\s*<=\s*(\d+)", text
    )
    if not _is_int(default) or bounds is None:
        raise ModelError(
            f"module {name}: shard_count needs a whole-number default and a validation "
            "'var.shard_count >= N && var.shard_count <= M' for the collector to read"
        )
    return f"default {default}, {bounds.group(1)} to {bounds.group(2)}"


def _module_sources(name: str, text: str) -> tuple[str, ...]:
    words = set()
    for provider in re.findall(
        r'category\s*=\s*"Source"[^}]*?provider\s*=\s*"([^"]+)"', text, flags=re.DOTALL
    ):
        if provider not in SOURCE_WORDS:
            raise ModelError(
                f"module {name}: its pipeline reads its source from a {provider!r} "
                f"action, and the collector has words for {', '.join(sorted(SOURCE_WORDS))} only"
            )
        words.add(SOURCE_WORDS[provider])
    return tuple(sorted(words))


def read_module(root: Path, name: str) -> ModuleFacts:
    """The facts of the module in ``deploy/terraform/modules/<name>``."""
    checks = _docs_checks()
    directory = Path(root) / TERRAFORM_MODULES / name
    raw = {}
    for path in sorted(directory.glob("*.tf")):
        raw[path.name] = path.read_text(encoding="utf-8")
    variables: dict[str, Any] = {}
    for text in raw.values():
        variables.update(checks.terraform_variables(text))
    text = "\n".join(_without_hcl_comments(body) for body in raw.values())
    required = set(re.findall(r'required_version\s*=\s*"([^"]+)"', text))
    provider = set(
        re.findall(
            r'\baws\s*=\s*\{[^{}]*?\bversion\s*=\s*"([^"]+)"', text, flags=re.DOTALL
        )
    )
    architecture, variable = _architecture_cell(name, variables, text, checks)
    return ModuleFacts(
        name=name,
        terraform_version=version_words(
            _only_value(name, "required_version", required)
        ),
        aws_provider=version_words(_only_value(name, "aws provider version", provider)),
        variables=frozenset(variables),
        defaults=variables,
        architecture=architecture,
        architecture_variable=variable,
        shards=_shard_cell(name, variables, text),
        pipeline_sources=_module_sources(name, text),
        x86_images=frozenset(
            re.findall(r"aws/codebuild/amazonlinux-x86_64-standard:[0-9][0-9.]*", text)
        ),
    )


# --- the CDK construct --------------------------------------------------------------------


@dataclass(frozen=True)
class ConstructProperty:
    """One optional property of the construct's props interface.

    ``default`` is the code the property's doc comment gives after ``@default``, with
    quotes taken off a string, or None when the comment has no such tag. ``described``
    is True when the comment gives the default in words (``@default - a pinned tag``),
    which the docs checks do not compare and this table does not copy.
    """

    name: str
    default: str | None
    described: bool


def _braced(text: str, start: int, what: str) -> str:
    depth, index = 1, start
    while index < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[index], 0)
        index += 1
    if depth:
        raise ModelError(f"{what}: its braces are not closed")
    return text[start : index - 1]


def construct_properties(root: Path) -> list[ConstructProperty]:
    """The optional properties of the construct's props interface, in source order.

    The properties come from ``typescript_section`` in scripts/docs_checks.py, the
    reader the docs' own options tables use, so this table and those agree on which
    properties exist and what their comments state. A property without a ``?`` is
    required, has no value to show when unset, and is left out.
    """
    section, problem = _docs_checks().typescript_section(
        f"typescript:{CONSTRUCT_SOURCE}:{CONSTRUCT_PROPS}", Path(root)
    )
    if section is None:
        raise ModelError(
            problem or f"{CONSTRUCT_SOURCE}: {CONSTRUCT_PROPS} cannot be read"
        )
    properties = []
    for name, spec in section.keys.items():
        if spec.required:
            continue
        if not spec.compare:
            properties.append(ConstructProperty(name, None, True))
            continue
        written = getattr(spec.default, "text", spec.default)
        if written is not None and not (isinstance(written, str) and written):
            raise ModelError(
                f"{CONSTRUCT_SOURCE}: the default of {name} is not code text the "
                "collector can show"
            )
        properties.append(ConstructProperty(name, written, False))
    return properties


def enum_values(text: str, enum: str) -> list[str]:
    """The string values of a TypeScript enumeration, in the order it declares them."""
    start = re.search(rf"\bexport\s+enum\s+{re.escape(enum)}\s*{{", text)
    if start is None:
        raise ModelError(f"{CONSTRUCT_TYPES} declares no enumeration {enum}")
    body = re.sub(
        r"/\*.*?\*/",
        "",
        _braced(text, start.end(), f"the enumeration {enum}"),
        flags=re.DOTALL,
    )
    return re.findall(
        r"""^\s*[A-Z][A-Z0-9_]*\s*=\s*['"]([^'"]*)['"]\s*,""", body, flags=re.MULTILINE
    )


@dataclass(frozen=True)
class ConstructFacts:
    node: str
    peers: Mapping[str, str]
    modes: tuple[str, ...]
    properties: tuple[ConstructProperty, ...]


def read_construct(root: Path) -> ConstructFacts:
    try:
        package = json.loads(_read_text(root, CONSTRUCT_PACKAGE))
    except ValueError as error:
        raise ModelError(
            f"{CONSTRUCT_PACKAGE} cannot be read as JSON ({error})"
        ) from error
    if package.get("private") is not True:
        raise ModelError(
            f"{CONSTRUCT_PACKAGE} is no longer private, and the status cell has no "
            "wording for a published package; read where it is published and add that"
        )
    engines = package.get("engines")
    node = engines.get("node") if isinstance(engines, dict) else None
    if not isinstance(node, str):
        raise ModelError(f"{CONSTRUCT_PACKAGE} declares no engines.node")
    peers = package.get("peerDependencies") or {}
    unknown = sorted(set(peers) - set(PEER_COLUMNS))
    if unknown:
        raise ModelError(
            f"{CONSTRUCT_PACKAGE}: the peer dependency {unknown[0]!r} has no column; "
            "add one to PEER_COLUMNS"
        )
    missing = sorted(set(PEER_COLUMNS) - set(peers))
    if missing:
        raise ModelError(
            f"{CONSTRUCT_PACKAGE} declares no peer dependency {missing[0]!r}"
        )
    source = _read_text(root, CONSTRUCT_SOURCE)
    if not re.search(rf"\bexport\s+class\s+{CONSTRUCT_CLASS}\b", source):
        raise ModelError(
            f"{CONSTRUCT_SOURCE} no longer exports the class {CONSTRUCT_CLASS}"
        )
    modes = enum_values(_read_text(root, CONSTRUCT_TYPES), INSTALL_MODE_ENUM)
    registered = [
        mode for fact in CITED if fact.kind == "mode" for mode in fact.applies_to
    ]
    problems = [
        f"{mode}: {INSTALL_MODE_ENUM} has this member, but no cited fact describes its "
        "install mode"
        for mode in modes
        if mode not in registered
    ]
    problems += [
        f"{mode}: it is registered as an install mode, but {INSTALL_MODE_ENUM} no "
        "longer has it"
        for mode in registered
        if mode not in modes
    ]
    if problems:
        raise ModelError("; ".join(problems))
    return ConstructFacts(
        node=version_words(node),
        peers={PEER_COLUMNS[name]: version_words(spec) for name, spec in peers.items()},
        modes=tuple(modes),
        properties=tuple(construct_properties(root)),
    )


# --- the scanner cells ----------------------------------------------------------------


@dataclass(frozen=True)
class ScannerCells:
    """The three scanner cells of a target: the count, the built-in and the alpha names."""

    count: str
    builtin: str
    alpha: str


ScannerReader = Callable[[Sequence[tuple[str, str]]], ScannerCells]

_PAIR_ARCHITECTURE = {"arm64": "arm64", "x86_64": "amd64"}


def _install_routes():
    """scripts/_install_routes.py, imported by its plain name, which tests share."""
    with _scripts_on_path():
        return importlib.import_module("_install_routes")


def _combined(routes: Any, availabilities: Sequence[Any]) -> Any:
    """One availability: each scanner as the worst of the images' answers for it."""
    rank = {
        routes.Status.AVAILABLE: 0,
        routes.Status.OPT_IN: 1,
        routes.Status.MISSING: 2,
    }
    first = availabilities[0]
    if all(other.rows == first.rows for other in availabilities[1:]):
        return first
    rows = []
    for index, row in enumerate(first.rows):
        chosen = row
        for other in availabilities[1:]:
            candidate = other.rows[index]
            if candidate.scanner != row.scanner:
                raise ModelError(
                    "the install routes answered with different scanners for two images"
                )
            if rank[candidate.status] > rank[chosen.status]:
                chosen = candidate
        rows.append(chosen)
    return routes.Availability(env=first.env, rows=tuple(rows))


def install_route_reader() -> ScannerReader:
    """The scanner cells as the install routes answer them, for the images given.

    The registers are read once, when the first cell is asked for.
    """
    state: dict[str, Any] = {}

    def read(envs: Sequence[tuple[str, str]]) -> ScannerCells:
        routes = _install_routes()
        if "registers" not in state:
            state["registers"] = routes.Registers.read()
        availabilities = [
            routes.scanners_for(
                routes.Env(
                    "linux",
                    _PAIR_ARCHITECTURE[architecture],
                    routes.RunMode.container,
                    routes.Provision(
                        "image", image_stage=stage, tools=routes.ALL_TOOLS
                    ),
                ),
                state["registers"],
            )
            for architecture, stage in envs
        ]
        combined = _combined(routes, availabilities)
        names = routes.scanner_names(combined)
        cells = ScannerCells(
            count=routes.scanner_set_cell(combined),
            builtin=", ".join(names.builtin),
            alpha=", ".join(names.alpha),
        )
        if not cells.builtin or not cells.alpha:
            raise ModelError(
                "the install routes name no "
                f"{'built-in' if not cells.builtin else 'alpha'} scanner for these "
                "images, and an empty cell has no spelling the docs checks accept"
            )
        return cells

    return read


# --- the columns ----------------------------------------------------------------------

_BOTH = frozenset({README, DOCS})
_DOCS_ONLY = frozenset({DOCS})


def _name_column(key: str, header: str, source: str) -> Column:
    return Column(key=key, header=header, views=_BOTH, kind=NAME, source=source)


def _value_column(
    key: str, header: str, pattern: str, source: str, views: frozenset = _BOTH
) -> Column:
    return Column(
        key=key, header=header, views=views, kind=VALUE, pattern=pattern, source=source
    )


def _state_column(
    key: str, header: str, source: str, views: frozenset = _BOTH
) -> Column:
    return Column(key=key, header=header, views=views, kind=STATE, source=source)


_CODE = r"`[^`]+`"
_MODULE_CODE = r"`[a-z0-9][a-z0-9-]*`"
_MODULE_LIST = rf"{_MODULE_CODE}(?:, {_MODULE_CODE})*"
_RANGE = rf"{_VERSION} or later(?:, below {_VERSION})?"
_SCANNER_ITEM = r"`[A-Za-z0-9][A-Za-z0-9_-]*`(?: \([^()]*\))?"
_SCANNER_LIST = rf"{_SCANNER_ITEM}(?:, {_SCANNER_ITEM})*"
_WORKLOAD = "|".join(re.escape(word) for word in WORKLOAD_WORDS.values())
_COMPUTE = rf"(?:{_WORKLOAD})(?:, (?:{_WORKLOAD}))*|{re.escape(IMAGE_ONLY)}"
_SOURCE = "|".join(re.escape(word) for word in SOURCE_WORDS.values())
_SOURCE_LIST = rf"(?:{_SOURCE})(?:, (?:{_SOURCE}))*"
_BUILD_ENV = r"`[^`]+` on [A-Z][A-Z0-9_]*, (?:privileged|unprivileged), [0-9]+ minutes"
_SIZING = r"[0-9]+ MB memory, [0-9]+ s timeout, [0-9]+ MB ephemeral storage"
_PARAMETERS = r"`[A-Za-z][A-Za-z0-9]*`(?:, `[A-Za-z][A-Za-z0-9]*`)*"
_DEFAULT_CODE = r"[A-Za-z0-9_.-]+"


def _evidence_pattern() -> str:
    words = [f.text for f in CITED if f.kind == "evidence"] + [NO_DEPLOYMENT]
    return "|".join(re.escape(word) for word in words)


TARGET_COLUMNS = (
    _name_column(
        "target",
        "Target",
        "The Terraform module directory under deploy/terraform/modules that deploys "
        "the target, which is also the name the tables use for it.",
    ),
    _value_column(
        "summary",
        "Summary",
        r"[A-Z][^`]*\.",
        "The first sentence of the Description in the target's committed "
        "CloudFormation template.",
        _DOCS_ONLY,
    ),
    _value_column(
        "cdk_template",
        "CDK template",
        r"`[A-Za-z][A-Za-z0-9]*`",
        "The stack id the CDK app creates in deploy/cdk/bin/ash.ts, which is the "
        "name of the template file under deploy/cdk/templates.",
    ),
    _value_column(
        "terraform_module",
        "Terraform module",
        _MODULE_CODE,
        "The directory under deploy/terraform/modules that holds the module's "
        "variables.",
    ),
    _value_column(
        "compute",
        "Compute",
        _COMPUTE,
        "The resource types in the committed template: an AgentCore runtime, an ECS "
        "service on Fargate, a container Lambda function or a CodePipeline pipeline. "
        "A template with none of them only builds the image.",
    ),
    _value_column(
        "architecture",
        "Architecture",
        r"arm64|x86_64|arm64 and x86_64",
        "The architecture of each CodeBuild project in the template that builds the "
        "image, checked against the architecture the ECS task definition or the "
        "Lambda function declares.",
    ),
    _value_column(
        "image",
        "Image",
        re.escape(_fact("distribution").text),
        "A sentence of deploy/README.md that the generator checks against that file.",
        _DOCS_ONLY,
    ),
    _value_column(
        "evidence",
        "Evidence",
        _evidence_pattern(),
        "A sentence of deploy/cdk/README.md about what has been deployed, checked "
        "against that file by the generator. A target no such sentence names reads "
        f"{NO_DEPLOYMENT}.",
        _DOCS_ONLY,
    ),
    _value_column(
        "scanner_set",
        "Scanner set",
        r"all built-in|[0-9]+ of [0-9]+ built-in",
        "The install routes' answer for the image the target builds: whether every "
        "built-in scanner is available in it, or how many are.",
    ),
    _value_column(
        "builtin_scanners",
        "Built-in scanners",
        _SCANNER_LIST,
        "The built-in scanners of that answer, each one the image lacks with the "
        "reason.",
        _DOCS_ONLY,
    ),
    _value_column(
        "alpha_scanners",
        "Alpha scanners",
        _SCANNER_LIST,
        "The alpha scanners the image can run once their module is listed in "
        "ash_plugin_modules.",
        _DOCS_ONLY,
    ),
)

_TARGET_NAME = _name_column(
    "target",
    "Target",
    "The Terraform module directory that deploys the same target.",
)

TEMPLATE_COLUMNS = (
    _TARGET_NAME,
    _value_column(
        "cdk_template",
        "CDK template",
        r"`[A-Za-z][A-Za-z0-9]*`",
        "The stack id, which is the name of the template file under "
        "deploy/cdk/templates.",
        _DOCS_ONLY,
    ),
    _value_column(
        "image_stage",
        "Image stage",
        r"[a-z][a-z-]*(?: and [a-z][a-z-]*)?",
        "The stage of the ASH Dockerfile that each image build in the template names "
        "with --target in its buildspec.",
    ),
    _value_column(
        "build_environment",
        "Build environment",
        rf"{_BUILD_ENV}(?:; {_BUILD_ENV})*",
        "The Image, ComputeType, PrivilegedMode and TimeoutInMinutes of each "
        "CodeBuild project that builds the image.",
        _DOCS_ONLY,
    ),
    _value_column(
        "lambda_sizing",
        "Lambda sizing",
        rf"none|{_SIZING}(?:; {_SIZING})*",
        "MemorySize, Timeout and EphemeralStorage of a container Lambda function in "
        "the template; none when it has no such function.",
        _DOCS_ONLY,
    ),
    _value_column(
        "shards",
        "Shards",
        r"none|[0-9]+",
        "The ShardCount output of the template, the number of shard actions it was "
        "synthesized with; none for a template with no pipeline.",
    ),
    _value_column(
        "pipeline_source",
        "Pipeline source",
        rf"none|{_SOURCE_LIST}",
        "The provider of the Source action in the template's CodePipeline pipeline; "
        "none for a template with no pipeline.",
    ),
    _value_column(
        "parameters",
        "Target-specific parameters",
        rf"none|{_PARAMETERS}",
        "The CloudFormation parameters the template declares that not every template "
        "with a workload declares.",
        _DOCS_ONLY,
    ),
    _value_column(
        "scripted_launch",
        "Scripted launch",
        r"template body or URL|template URL only",
        "The size of the committed template file against the 51,200 bytes "
        "CloudFormation accepts as a template body in a request. A larger template "
        "has to be launched from a template URL.",
    ),
)

MODULE_COLUMNS = (
    _name_column(
        "module",
        "Module",
        "The directory under deploy/terraform/modules that holds a variables.tf.",
    ),
    _value_column(
        "terraform_version",
        "Terraform version",
        _RANGE,
        "required_version in the module's .tf files, worded without comparison signs.",
    ),
    _value_column(
        "aws_provider",
        "AWS provider",
        _RANGE,
        "The version constraint of the aws provider in the module's .tf files.",
        _DOCS_ONLY,
    ),
    _value_column(
        "architecture",
        "Architecture choice",
        rf"none|`[a-z][a-z0-9_]*` \(default `{_DEFAULT_CODE}`; one of "
        rf"`{_DEFAULT_CODE}`(?:, `{_DEFAULT_CODE}`)*\)",
        "The module's variable whose name contains architecture, with its default and "
        "the values its validation accepts; none for a module without one.",
    ),
    _value_column(
        "shards",
        "Shards",
        r"none|default [0-9]+, [0-9]+ to [0-9]+",
        "The default of the shard_count variable and the range its validation "
        "accepts; none for a module without it.",
    ),
    _value_column(
        "pipeline_source",
        "Pipeline source",
        rf"none|{_SOURCE_LIST}",
        "The provider of the Source action in the module's pipeline; none for a "
        "module with no pipeline.",
    ),
)

DIFFER_COLUMNS = (
    _name_column(
        "aspect",
        "Aspect",
        "The things the two implementations are known to do differently. A row is "
        "shown only while the committed files still differ.",
    ),
    _value_column(
        "what",
        "What differs",
        r"[a-z][A-Za-z0-9_ ,.'-]*",
        "A fixed description of the aspect.",
        _DOCS_ONLY,
    ),
    _value_column(
        "cdk",
        "CDK",
        rf"{_CODE}(?:, {_CODE})*|[A-Za-z][A-Za-z0-9 ,-]*",
        "Read from the committed CloudFormation templates.",
    ),
    _value_column(
        "terraform",
        "Terraform",
        rf"{_CODE}(?:, {_CODE})*|[A-Za-z][A-Za-z0-9 ,-]*",
        "Read from the Terraform modules' .tf files.",
    ),
)

LIMIT_COLUMNS = (
    _name_column(
        "limit",
        "Limit",
        "The name of the cited sentence.",
    ),
    _value_column(
        "statement",
        "Statement",
        r"[A-Z][^`]*\.",
        "A sentence that the file named under Source still supports, checked "
        "against that file by the generator.",
    ),
    _value_column(
        "applies_to",
        "Applies to",
        _MODULE_LIST,
        "The targets the sentence is about, by module name.",
    ),
    _value_column(
        "source",
        "Source",
        r"`[A-Za-z0-9._/-]+`",
        "The file the sentence is checked against.",
        _DOCS_ONLY,
    ),
)

CONSTRUCT_COLUMNS = (
    _name_column("construct", "Construct", "The exported class of the construct."),
    _value_column(
        "status",
        "Status",
        re.escape(NOT_PUBLISHED),
        "The private flag in the package's package.json: a private package is not "
        "published to any registry.",
    ),
    _value_column(
        "node",
        "Node.js",
        rf"{_VERSION} or later",
        "engines.node in the package's package.json.",
    ),
    _value_column(
        "cdk_lib",
        "CDK library",
        _RANGE,
        "The aws-cdk-lib entry of peerDependencies in the package's package.json.",
        _DOCS_ONLY,
    ),
    _value_column(
        "constructs",
        "Constructs library",
        _RANGE,
        "The constructs entry of peerDependencies in the package's package.json.",
        _DOCS_ONLY,
    ),
    _value_column(
        "install_modes",
        "Install modes",
        r"`[a-z0-9]+`(?:, `[a-z0-9]+`)*",
        f"The members of the {INSTALL_MODE_ENUM} enumeration in the construct's "
        "src/types.ts.",
    ),
    _state_column(
        "scanner_set",
        "Scanner set",
        "Not read: nothing in the repository measures which scanners a pipeline's "
        "build image provides.",
    ),
)

PROPERTY_COLUMNS = (
    _name_column(
        "name",
        "Property key",
        "The property's name in kebab case.",
    ),
    _value_column(
        "property",
        "Property",
        r"`[A-Za-z][A-Za-z0-9]*`",
        f"The property's name in the {CONSTRUCT_PROPS} interface of the construct.",
    ),
    _value_column(
        "value",
        "Value when unset",
        rf"`[^`]+`|{NOT_DECLARED}|{DESCRIBED}",
        "The text after @default in the property's doc comment, as a code span: a "
        "value, or a code expression such as an enumeration member. A comment that "
        f"gives the default in words reads {DESCRIBED}, and one with no @default "
        f"reads {NOT_DECLARED}.",
    ),
)

MODE_COLUMNS = (
    _name_column(
        "mode",
        "Mode",
        f"The value of a member of the {INSTALL_MODE_ENUM} enumeration.",
    ),
    _value_column(
        "installs",
        "What it installs",
        r"[a-z].*[A-Za-z]",
        "A sentence of the member's doc comment in the construct's src/types.ts, "
        "checked against that file by the generator.",
    ),
    _state_column(
        "scanner_set",
        "Scanner set",
        "Not read: the scanners depend on the build image a pipeline picks, and "
        "nothing in the repository measures them.",
    ),
)

_CONTRACT_NAME = _name_column(
    "contract",
    "Shared name",
    "The CloudFormation parameter name in kebab case; ShardCount is a template output.",
)


def _contract_columns() -> tuple[Column, ...]:
    modules = tuple(
        _state_column(
            target.key.replace("-", "_"),
            target.key,
            f"Whether the module {target.key} declares a variable of exactly the name "
            "under Terraform name.",
            _DOCS_ONLY,
        )
        for target in TARGETS
    )
    return (
        _CONTRACT_NAME,
        _value_column(
            "parameter",
            "CloudFormation name",
            r"`[A-Za-z][A-Za-z0-9]*`",
            "A parameter of at least one committed template, or the ShardCount output.",
        ),
        _value_column(
            "terraform_name",
            "Terraform name",
            r"none|`[a-z][a-z0-9_]*`",
            "The variable the Terraform modules take for the same setting: the "
            "parameter name in snake case, or the variable the generator is told to "
            "expect where the modules spell it differently. None when no module takes "
            "the setting.",
        ),
        *modules,
    )


# --- the matrices ---------------------------------------------------------------------


def _summary(facts: TemplateFacts) -> str:
    found = re.match(r"(.+?\.)(?:\s|$)", facts.description.strip())
    if found is None:
        raise ModelError(f"{facts.stack}: its Description has no sentence that ends")
    return found.group(1)


def _evidence(target: Target) -> str:
    texts = [
        fact.text
        for fact in CITED
        if fact.kind == "evidence" and target.key in fact.applies_to
    ]
    return texts[0] if texts else NO_DEPLOYMENT


def _images(facts: TemplateFacts) -> tuple[tuple[str, str], ...]:
    return tuple(
        sorted(
            {
                (build.architecture, stage)
                for build in facts.builds
                for stage in build.stages
            }
        )
    )


def _targets_matrix(
    facts: Mapping[str, TemplateFacts], scanners: ScannerReader
) -> Matrix:
    rows = []
    for target in TARGETS:
        found = facts[target.key]
        cells = scanners(_images(found))
        rows.append(
            Row(
                key=target.key,
                cells={
                    "target": target.key,
                    "summary": _summary(found),
                    "cdk_template": f"`{target.stack}`",
                    "terraform_module": f"`{target.key}`",
                    "compute": ", ".join(found.workloads) or IMAGE_ONLY,
                    "architecture": _and(
                        sorted({b.architecture for b in found.builds})
                    ),
                    "image": _fact("distribution").text,
                    "evidence": _evidence(target),
                    "scanner_set": cells.count,
                    "builtin_scanners": cells.builtin,
                    "alpha_scanners": cells.alpha,
                },
            )
        )
    return Matrix(
        name="aws-targets",
        title="AWS targets",
        columns=TARGET_COLUMNS,
        rows=tuple(rows),
        members=frozenset(target.key for target in TARGETS),
        intro=(
            "One row for each AWS deployment target: the CDK stack and the Terraform "
            "module that deploy it. The compute, the architecture and the scanner "
            "cells are read from the committed CloudFormation template. The image and "
            "evidence cells repeat a sentence of the deploy READMEs that the generator "
            "checks against the file it comes from."
        ),
        notes=(
            (
                f"A target whose evidence cell reads {NO_DEPLOYMENT} has no "
                "deployment named in the deploy READMEs. That says nothing about "
                "whether the target works."
            ),
            (
                "A scanner counts for a target only when every image the target "
                "builds provides it. A built-in scanner the image lacks is listed "
                "with the reason, and an alpha scanner runs once its module is "
                "listed in ash_plugin_modules."
            ),
        ),
    )


def _specific_parameters(
    facts: Mapping[str, TemplateFacts],
) -> dict[str, tuple[str, ...]]:
    workloads = [found for found in facts.values() if found.workloads]
    common = (
        set.intersection(*(set(found.parameters) for found in workloads))
        if workloads
        else set()
    )
    return {
        key: tuple(sorted(set(found.parameters) - common))
        for key, found in facts.items()
    }


def _templates_matrix(facts: Mapping[str, TemplateFacts]) -> Matrix:
    specific = _specific_parameters(facts)
    rows = []
    for target in TARGETS:
        found = facts[target.key]
        rows.append(
            Row(
                key=target.key,
                cells={
                    "target": target.key,
                    "cdk_template": f"`{target.stack}`",
                    "image_stage": _and(
                        sorted({s for b in found.builds for s in b.stages})
                    ),
                    "build_environment": "; ".join(
                        dict.fromkeys(build.environment for build in found.builds)
                    ),
                    "lambda_sizing": found.lambda_sizing or "none",
                    "shards": "none" if found.shards is None else str(found.shards),
                    "pipeline_source": ", ".join(found.pipeline_sources) or "none",
                    "parameters": _code_list(specific[target.key]) or "none",
                    "scripted_launch": launch_words(found.size),
                },
            )
        )
    return Matrix(
        name="aws-cdk-templates",
        title="AWS CDK templates",
        columns=TEMPLATE_COLUMNS,
        rows=tuple(rows),
        members=frozenset(target.key for target in TARGETS),
        intro=(
            "One row for each committed CloudFormation template under "
            "deploy/cdk/templates. Each cell is read from the template itself: the "
            "resources it declares, the CodeBuild projects that build the image and "
            "the size of the file."
        ),
        notes=(
            (
                "CloudFormation accepts a template body of at most 51,200 bytes in a "
                "request, so only a template of that size or less can be passed "
                "inline to create-stack. A larger template is uploaded to S3 and "
                "launched from its URL, where the limit is 1 MB. See the "
                f"[CloudFormation quotas]({QUOTAS_URL})."
            ),
            (
                "Target-specific parameters lists the parameters a template "
                "declares that not every template with a workload declares. A "
                "template whose parameters are all shared shows none."
            ),
        ),
    )


def _modules_matrix(modules: Mapping[str, ModuleFacts]) -> Matrix:
    rows = []
    for target in TARGETS:
        found = modules[target.key]
        rows.append(
            Row(
                key=target.key,
                cells={
                    "module": target.key,
                    "terraform_version": found.terraform_version,
                    "aws_provider": found.aws_provider,
                    "architecture": found.architecture,
                    "shards": found.shards,
                    "pipeline_source": ", ".join(found.pipeline_sources) or "none",
                },
            )
        )
    return Matrix(
        name="aws-terraform-modules",
        title="AWS Terraform modules",
        columns=MODULE_COLUMNS,
        rows=tuple(rows),
        members=frozenset(target.key for target in TARGETS),
        intro=(
            "One row for each Terraform module under deploy/terraform/modules. Each "
            "cell is read from the module's .tf files: its version constraints, its "
            "variables and its pipeline resources."
        ),
        notes=(
            (
                "The architecture cell names the module's variable, its default and "
                "the values its validation accepts. A module with no variable whose "
                "name contains architecture shows none."
            ),
        ),
    )


def _contract_pairs(
    facts: Mapping[str, TemplateFacts], modules: Mapping[str, ModuleFacts]
) -> list[tuple[str, str | None]]:
    """Each shared name with the variable that takes its place, or a refusal naming it.

    The names are the parameters the templates declare and the shard count output. A
    name whose variable no module declares is refused, and so is a registered name no
    template declares, or a registered None that a module now declares a variable for,
    so the registry cannot go stale without the generator saying which entry.
    """
    declared = {name for found in facts.values() for name in found.parameters}
    problems = []
    if not any(found.shards is not None for found in facts.values()):
        problems.append(
            f"{SHARD_PARAMETER}: no template has a pipeline, so none has this output"
        )
    problems += [
        f"{name}: the variable contract names this parameter, but no template "
        "declares it"
        for name in sorted(set(VARIABLE_OF) - declared)
    ]
    in_modules = set().union(*(found.variables for found in modules.values()))
    pairs = []
    for name in sorted(declared | {SHARD_PARAMETER}):
        variable = VARIABLE_OF[name] if name in VARIABLE_OF else _snake(name)
        if variable is None:
            if _snake(name) in in_modules:
                problems.append(
                    f"{name}: the contract says no Terraform variable takes its "
                    f"place, but a module declares {_snake(name)}"
                )
        elif variable not in in_modules:
            problems.append(
                f"{name}: no module declares the variable {variable}; name the "
                "variable that takes its place in VARIABLE_OF, or None"
            )
        pairs.append((name, variable))
    if problems:
        raise ModelError("; ".join(problems))
    return pairs


def _contract_matrix(
    facts: Mapping[str, TemplateFacts], modules: Mapping[str, ModuleFacts]
) -> Matrix:
    rows = []
    for parameter, variable in _contract_pairs(facts, modules):
        cells = {
            "contract": _kebab(parameter),
            "parameter": f"`{parameter}`",
            "terraform_name": f"`{variable}`" if variable else "none",
        }
        for target in TARGETS:
            has = variable is not None and variable in modules[target.key].variables
            cells[target.key.replace("-", "_")] = "yes" if has else "no"
        rows.append(Row(key=_kebab(parameter), cells=cells))
    return Matrix(
        name="aws-variable-contract",
        title="AWS variable contract",
        columns=_contract_columns(),
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=(
            "The names the CDK templates and the Terraform modules share. A row is a "
            "CloudFormation parameter, or the ShardCount template output. A cell says "
            "whether the module declares a variable of exactly that name, so a "
            "setting a module carries under another name shows no."
        ),
    )


_WHAT = {
    "executor-source": "where the distributed pipeline reads the code it scans from",
    "architecture-choice": "how the image architecture is chosen",
    "x86-build-image": "the CodeBuild image the x86_64 image build runs on",
    "rebuild-default": "the schedule the image is rebuilt on unless you change it",
}


def _differences(
    facts: Mapping[str, TemplateFacts], modules: Mapping[str, ModuleFacts]
) -> list[Row]:
    """The aspects on which the templates and the modules disagree now."""
    rows = []

    def add(aspect: str, cdk: str, terraform: str) -> None:
        rows.append(
            Row(
                key=aspect,
                cells={
                    "aspect": aspect,
                    "what": _WHAT[aspect],
                    "cdk": cdk,
                    "terraform": terraform,
                },
            )
        )

    cdk_sources = sorted(
        {s for found in facts.values() for s in found.pipeline_sources}
    )
    tf_sources = sorted(
        {s for found in modules.values() for s in found.pipeline_sources}
    )
    if cdk_sources and tf_sources and cdk_sources != tf_sources:
        add("executor-source", ", ".join(cdk_sources), ", ".join(tf_sources))

    chooses = [
        target.key for target in TARGETS if modules[target.key].architecture_variable
    ]
    template_chooses = any(
        "architecture" in name.lower()
        for found in facts.values()
        for name in found.parameters
    )
    if chooses and not template_chooses:
        add(
            "architecture-choice",
            "fixed in each template",
            f"a variable on {_list_words(chooses)}",
        )

    cdk_images = sorted(
        {
            build.image
            for found in facts.values()
            for build in found.builds
            if build.architecture == "x86_64"
        }
    )
    tf_images = sorted(set().union(*(found.x86_images for found in modules.values())))
    if cdk_images and tf_images and cdk_images != tf_images:
        add("x86-build-image", _code_list(cdk_images), _code_list(tf_images))

    cdk_rebuild = sorted(
        {
            found.parameter_defaults["RebuildSchedule"]
            for found in facts.values()
            if isinstance(found.parameter_defaults.get("RebuildSchedule"), str)
        }
    )
    tf_rebuild = sorted(
        {
            found.defaults["rebuild_schedule"]
            for found in modules.values()
            if isinstance(found.defaults.get("rebuild_schedule"), str)
        }
    )
    if cdk_rebuild and tf_rebuild and cdk_rebuild != tf_rebuild:
        add("rebuild-default", _code_list(cdk_rebuild), _code_list(tf_rebuild))
    return rows


def _differ_matrix(
    facts: Mapping[str, TemplateFacts], modules: Mapping[str, ModuleFacts]
) -> Matrix:
    rows = _differences(facts, modules)
    return Matrix(
        name="where-cdk-and-terraform-differ",
        title="Where CDK and Terraform differ",
        columns=DIFFER_COLUMNS,
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=(
            "Where the two implementations of the same targets are known to do things "
            "differently. Each row is built from both readers and shown only while the "
            "committed files differ: once the code is aligned the row is gone."
        ),
    )


def _limits_matrix() -> Matrix:
    rows = [
        Row(
            key=fact.key,
            cells={
                "limit": fact.key,
                "statement": fact.text,
                "applies_to": _code_list(fact.applies_to),
                "source": f"`{fact.path}`",
            },
        )
        for fact in CITED
        if fact.kind == "limit"
    ]
    return Matrix(
        name="aws-target-limits",
        title="AWS target limits",
        columns=LIMIT_COLUMNS,
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=(
            "Limits and caveats a deployment inherits. Each one is a sentence of the "
            "repository's own documents or source, checked against that file when the "
            "page is generated."
        ),
    )


def _construct_matrix(construct: ConstructFacts) -> Matrix:
    row = Row(
        key=CONSTRUCT_KEY,
        cells={
            "construct": CONSTRUCT_KEY,
            "status": NOT_PUBLISHED,
            "node": construct.node,
            "cdk_lib": construct.peers["cdk_lib"],
            "constructs": construct.peers["constructs"],
            "install_modes": _code_list(construct.modes),
            "scanner_set": NOT_MEASURED,
        },
    )
    return Matrix(
        name="cdk-construct",
        title="CDK construct",
        columns=CONSTRUCT_COLUMNS,
        rows=(row,),
        members=frozenset({CONSTRUCT_KEY}),
        intro=(
            "The CDK Pipelines construct under deploy/cdk-constructs. Its status, its "
            "engine and peer ranges and its install modes are read from its "
            "package.json and its TypeScript source."
        ),
        notes=(
            (
                "The scanner set depends on the build image and the install mode a "
                "pipeline picks, and nothing in the repository measures it, so the "
                f"cell says {NOT_MEASURED}."
            ),
        ),
    )


def _property_value(prop: ConstructProperty) -> str:
    if prop.described:
        return DESCRIBED
    if prop.default is None:
        return NOT_DECLARED
    return f"`{prop.default}`"


def _properties_matrix(construct: ConstructFacts) -> Matrix:
    rows = [
        Row(
            key=_kebab(prop.name),
            cells={
                "name": _kebab(prop.name),
                "property": f"`{prop.name}`",
                "value": _property_value(prop),
            },
        )
        for prop in construct.properties
    ]
    return Matrix(
        name="cdk-construct-properties",
        title="CDK construct properties",
        columns=PROPERTY_COLUMNS,
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=(
            "The optional properties of the construct's props interface, with the "
            "value its source states when a property is left unset. A property the "
            "interface requires has no such value and is not listed."
        ),
        notes=(
            (
                "A property whose comment gives the default in words, such as a "
                "pinned release or none, reads described in words: the docs checks "
                "do not compare such a default, and this table does not copy it."
            ),
        ),
    )


def _modes_matrix(construct: ConstructFacts) -> Matrix:
    texts = {
        mode: fact.text
        for fact in CITED
        if fact.kind == "mode"
        for mode in fact.applies_to
    }
    rows = [
        Row(
            key=mode,
            cells={"mode": mode, "installs": texts[mode], "scanner_set": NOT_MEASURED},
        )
        for mode in construct.modes
    ]
    return Matrix(
        name="cdk-install-modes",
        title="CDK install modes",
        columns=MODE_COLUMNS,
        rows=tuple(rows),
        members=frozenset(construct.modes),
        intro=(
            "How the construct gets the ASH command line into the build container. "
            "One row for each member of the install-mode enumeration."
        ),
    )


# --- putting it together --------------------------------------------------------------


def collect_matrices(
    root: Path, scanners: ScannerReader | None = None
) -> dict[str, Matrix]:
    """Every matrix of this module, by name, read from the files under ``root``.

    ``scanners`` answers the scanner cells for the images a target builds; the default
    asks the install routes. A test of the file readers passes a stand-in.
    """
    root = Path(root)
    _check_registry()
    check_cited(root)
    _check_totality(root)
    facts = _read_templates(root)
    modules = {target.key: read_module(root, target.key) for target in TARGETS}
    construct = read_construct(root)
    reader = install_route_reader() if scanners is None else scanners
    built = (
        _targets_matrix(facts, reader),
        _templates_matrix(facts),
        _modules_matrix(modules),
        _contract_matrix(facts, modules),
        _differ_matrix(facts, modules),
        _limits_matrix(),
        _construct_matrix(construct),
        _properties_matrix(construct),
        _modes_matrix(construct),
    )
    return {matrix.name: matrix for matrix in built}


def rendered_matrices() -> frozenset[str]:
    """The matrices a page or a block of the destination registry renders.

    The registry is read as data, as the generator reads it, so nothing in it runs.
    """
    path = _SCRIPTS / "_matrix_destinations.py"
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), path.name)
        shown: set[str] = set()
        for node in tree.body:
            if not isinstance(node, ast.Assign) or len(node.targets) != 1:
                continue
            target = node.targets[0]
            if not isinstance(target, ast.Name):
                continue
            if target.id == "PAGES":
                for entry in ast.literal_eval(node.value):
                    shown.update(entry["sections"])
            elif target.id == "BLOCKS":
                shown.update(entry["matrix"] for entry in ast.literal_eval(node.value))
    except (OSError, SyntaxError, ValueError, KeyError, TypeError) as error:
        raise ModelError(f"{path.name} cannot be read ({error})") from error
    return frozenset(shown)


def _repository_stack_names() -> Mapping[str, str]:
    return stack_names(_SCRIPTS.parent)


def _repository_module_names() -> Mapping[str, str]:
    return module_names(_SCRIPTS.parent)


class _AwsCollector:
    """The collector the generator finds in this module."""

    name = "aws-deploy"

    def collect(self, context: CollectContext) -> Sequence[Matrix]:
        return list(collect_matrices(context.docs_root).values())

    def second_sources(self) -> Sequence[SecondSource]:
        """An independent inventory for each table a page renders; none for the rest.

        A source for a matrix no page renders is a failure of the freshness gate, so
        this declares one only once the destination registry renders its matrix.
        """
        shown = rendered_matrices()
        sources = []
        if "aws-targets" in shown:
            sources.append(
                SecondSource(
                    label="AWS targets support matrix",
                    matrix="aws-targets",
                    header_cell="Target",
                    names=_repository_stack_names,
                )
            )
        if "aws-terraform-modules" in shown:
            sources.append(
                SecondSource(
                    label="AWS Terraform modules support matrix",
                    matrix="aws-terraform-modules",
                    header_cell="Module",
                    names=_repository_module_names,
                )
            )
        return sources


COLLECTOR = _AwsCollector()
