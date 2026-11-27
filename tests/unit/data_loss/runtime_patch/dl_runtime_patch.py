"""Shared fixtures for the runtime patch suites.

Import by dotted path:

    from tests.unit.data_loss.runtime_patch.dl_runtime_patch import base_config
"""

from pathlib import Path
from typing import Any, Dict, List

import yaml

from automated_security_helper.config.ash_config import (
    AshConfig,
    AshMcpConfig,
    RuntimeOverridesConfig,
)

OPEN_OVERRIDES = RuntimeOverridesConfig(
    enabled=True, allowed_paths=["/**"], denied_paths=[]
)


def base_config() -> AshConfig:
    return AshConfig(
        project_name="demo", global_settings={"severity_threshold": "MEDIUM"}
    )


def install_profiles(tmp_path: Path, configs: Dict[str, AshConfig]) -> None:
    """Write each config under tmp_path, register them as the profiles their keys
    name and install the registry.

    The registry is replaced by the call, so profiles a test needs together are
    installed by one call.
    """
    from automated_security_helper.cli.mcp.profile_registry import (
        register_profiles,
        set_profile_registry,
    )

    specs = []
    for name, config in configs.items():
        file = tmp_path / f"{name}.yaml"
        file.write_text(
            yaml.safe_dump(config.model_dump(by_alias=True)), encoding="utf-8"
        )
        specs.append(f"{name}={file}")
    set_profile_registry(register_profiles(specs))


def install_profile(name: str, tmp_path: Path, config: AshConfig) -> None:
    """Write ``config`` under tmp_path, register it as profile ``name`` and install
    the registry, as the select_profile tests of the MCP tools do."""
    install_profiles(tmp_path, {name: config})


def profile_with_open_overrides(project_name: str = "demo") -> AshConfig:
    return AshConfig(
        project_name=project_name,
        global_settings={
            "mcp": AshMcpConfig(
                runtime_overrides=RuntimeOverridesConfig(
                    enabled=True, allowed_paths=["/**"], denied_paths=[]
                )
            )
        },
    )


def valid_ops() -> List[Dict[str, Any]]:
    """Two ops that apply; a test puts the bad op between them."""
    return [
        {"op": "replace", "path": "/project_name", "value": "renamed"},
        {
            "op": "replace",
            "path": "/global_settings/severity_threshold",
            "value": "LOW",
        },
    ]


def with_bad_op_between(bad: Dict[str, Any]) -> List[Dict[str, Any]]:
    first, last = valid_ops()
    return [first, bad, last]
