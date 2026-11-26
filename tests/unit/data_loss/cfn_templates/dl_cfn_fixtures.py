"""Builders for the CloudFormation template suites.

Benign values only; no network and no process. Import by dotted path:

    from tests.unit.data_loss.cfn_templates.dl_cfn_fixtures import template_document
"""

import copy
from pathlib import Path
from typing import Any, Dict, List, Union

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.utils import cfn_template_discovery

RESOURCES: Dict[str, Any] = {
    "GoodBucket": {"Type": "AWS::S3::Bucket"},
    "MiddleTopic": {"Type": "AWS::SNS::Topic"},
    "GoodQueue": {"Type": "AWS::SQS::Queue"},
}


def template_document() -> Dict[str, Any]:
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": copy.deepcopy(RESOURCES),
    }


def resources_of(model: Any) -> Dict[str, Any]:
    """``{logical id: resource.model_dump()}`` in model order."""
    return {name: resource.model_dump() for name, resource in model.Resources.items()}


def lines_of(text: str, prefix: str) -> List[int]:
    """The 1-based numbers of the lines that start with *prefix*."""
    return [
        number
        for number, line in enumerate(text.split("\n"), start=1)
        if line.startswith(prefix)
    ]


def discovery_tree(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: Dict[str, Union[str, bytes]],
) -> PluginContext:
    """Write *files* under ``tmp_path/src`` and return a context whose scan set is
    exactly those files, sorted. Run ``discover_templates(context, "source", [])``."""
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    paths: List[str] = []
    for relative, content in files.items():
        target = source / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8", newline="")
        paths.append(str(target))
    monkeypatch.setattr(
        cfn_template_discovery, "scan_set", lambda **_kwargs: sorted(paths)
    )
    output = source / ".ash" / "ash_output"
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=get_default_config(),
    )
