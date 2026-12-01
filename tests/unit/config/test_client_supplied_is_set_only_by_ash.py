# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""``client_supplied`` is set by ASH, never by the config that holds the entry.

The marking says a suppression, ignore path or scanner exclusion came from an
MCP client, in a config it delivered or in config overrides it sent. ASH sets it
while resolving (``config/client_config_policy.py``); a value written in a config
file, of any tier, or set by an override is cleared first. A config ASH writes
(``config/config_writer.py``) does not hold it on a suppression, an ignore path
or a rule+path exclusion either: a file cannot set it, so a written mark would
only repeat what the next load clears.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List

import pytest
import yaml

from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.config_writer import (
    render_config_file,
    user_config_data,
)
from automated_security_helper.config.resolve_config import resolve_config
from automated_security_helper.models.core import (
    AshExclusion,
    AshSuppression,
    IgnorePathWithReason,
)

pytestmark = pytest.mark.unit

_ENTRY = {"path": "vendor/**", "reason": "third party", "client_supplied": True}


@pytest.fixture(autouse=True)
def _no_operator_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(tmp_path / "mcp-workspaces"))


def _marked_document() -> dict:
    # A copy of the entry at each place: one object repeated would be dumped as
    # a YAML alias, which ASH's config loader refuses.
    return {
        "global_settings": {
            "ignore_paths": [dict(_ENTRY)],
            "suppressions": [dict(_ENTRY)],
        },
        "scanners": {
            "bandit": {"options": {"excluded_paths": [dict(_ENTRY)]}},
            "checkov": {"options": {"skip_path": [dict(_ENTRY)]}},
        },
    }


def _marks(config: Any) -> List[bool]:
    entries = (
        list(config.global_settings.ignore_paths)
        + list(config.global_settings.suppressions)
        + list(config.scanners.bandit.options.excluded_paths)
        + list(config.scanners.checkov.options.skip_path)
    )
    assert len(entries) == 4
    return [entry.client_supplied for entry in entries]


def test_a_repository_config_cannot_mark_its_own_entries(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / ".git").mkdir()
    (repo / ".ash.yaml").write_text(
        yaml.safe_dump(_marked_document()), encoding="utf-8"
    )
    assert _marks(resolve_config(source_dir=repo)) == [False] * 4


def test_an_operator_config_cannot_mark_its_entries_either(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    operator = tmp_path / "operator" / "ash.yaml"
    operator.parent.mkdir()
    operator.write_text(yaml.safe_dump(_marked_document()), encoding="utf-8")
    assert _marks(resolve_config(config_path=operator, source_dir=repo)) == [False] * 4


def test_an_override_cannot_mark_an_entry(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    config = resolve_config(
        source_dir=repo,
        config_overrides=[
            (
                'global_settings.ignore_paths+=[{"path": "vendor/**", "reason": "r", '
                '"client_supplied": true}]'
            )
        ],
    )
    (entry,) = config.global_settings.ignore_paths
    assert entry.client_supplied is False


def test_an_entry_a_clients_config_overrides_supply_is_marked_with_no_file_delivered(
    tmp_path: Path,
) -> None:
    """An entry a client's config overrides supply is marked with no file delivered.

    The workspace tools resolve a client's ``config_overrides`` with
    ``client_overrides=True``. No file is delivered, but ASH marks what no
    operator source supplies (``apply_client_config_rules``). The control is the
    same override given as the operator's own ``--config-overrides``: the
    operator wrote it, so ASH leaves it unmarked.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    override = 'global_settings.ignore_paths+=[{"path": "client/**", "reason": "r"}]'

    operators = resolve_config(source_dir=repo, config_overrides=[override])
    clients = resolve_config(
        source_dir=repo, config_overrides=[override], client_overrides=True
    )

    (operators_entry,) = operators.global_settings.ignore_paths
    (clients_entry,) = clients.global_settings.ignore_paths
    # The control: both configs hold the same entry, and only the operator's own
    # overrides leave it unmarked.
    assert operators_entry.path == clients_entry.path == "client/**"
    assert operators_entry.client_supplied is False
    assert clients_entry.client_supplied is True


def _config_whose_entries_are_all_marked() -> AshConfig:
    """One entry of each kind in global_settings, each marked as ASH marks what a
    delivered config supplied."""
    return AshConfig(
        project_name="demo",
        global_settings={
            "ignore_paths": [dict(_ENTRY)],
            "suppressions": [dict(_ENTRY, rule_id="B101")],
            "exclusions": [dict(_ENTRY, rule_id="B101")],
        },
    )


def test_a_config_ash_writes_leaves_the_mark_off_every_entry(tmp_path: Path) -> None:
    """The writer leaves ``client_supplied`` off a suppression, an ignore path and
    a rule+path exclusion alike, in the data it builds and in the YAML it writes."""
    config = _config_whose_entries_are_all_marked()
    settings = config.global_settings
    entries = [*settings.ignore_paths, *settings.suppressions, *settings.exclusions]
    # The premise: every entry is marked, so a mark missing from what is written
    # was left out by the writer.
    assert [entry.client_supplied for entry in entries] == [True] * 3

    data = user_config_data(config)
    text = render_config_file(tmp_path / "ash.yaml", config, comments=[])
    for form, written in (("data", data), ("YAML", yaml.safe_load(text))):
        global_settings = written["global_settings"]
        (ignore_path,) = global_settings["ignore_paths"]
        (suppression,) = global_settings["suppressions"]
        (exclusion,) = global_settings["exclusions"]
        # The controls: each entry is read by its own fields, and the two kinds
        # the writer already handled are written without the mark.
        assert ignore_path["path"] == "vendor/**", form
        assert suppression["rule_id"] == "B101", form
        assert exclusion["rule_id"] == "B101", form
        assert exclusion["path"] == "vendor/**", form
        assert "client_supplied" not in ignore_path, form
        assert "client_supplied" not in suppression, form
        # ASH alone sets the mark, and a config file cannot set it.
        assert "client_supplied" not in exclusion, form


def test_the_client_supplied_description_names_every_kind_of_entry() -> None:
    """The field's description names each kind of entry ASH marks.

    ASH marks a suppression, an ignore path and a rule+path exclusion
    (``_mark_client_supplied``). Pydantic publishes the field's description into
    the config and results schemas and the generated configuration reference, so
    a description that names only suppressions and ignore paths reads there as if
    an exclusion were never marked. ``IgnorePathWithReason`` declares the field,
    and ``AshSuppression`` and ``AshExclusion`` inherit it.
    """
    for model in (IgnorePathWithReason, AshSuppression, AshExclusion):
        where = model.__name__
        # The controls: the model carries the field, its description is found and
        # not empty, and it names the two kinds it already named. A miss on the
        # third is then the wording, not a lookup that found some other text.
        assert "client_supplied" in model.model_fields, where
        description = model.model_fields["client_supplied"].description
        assert description, f"{where}: client_supplied has no description"
        assert "suppressions" in description, f"{where}: {description}"
        assert re.search(r"ignored? paths", description), f"{where}: {description}"
        assert "rule+path exclusions" in description, f"{where}: {description}"


@pytest.mark.parametrize(
    ("phrase", "says"),
    [
        pytest.param(
            "matches none from an operator source",
            "an entry that matches one from an operator source is not the client's",
            id="operator-match",
        ),
        pytest.param(
            "sent config overrides",
            "a client's config overrides count, though it delivered no file",
            id="client-overrides",
        ),
        pytest.param(
            "entry counts when a client delivered the policy file",
            "a workspace policy entry counts when a client delivered the policy file",
            id="delivered-policy",
        ),
        pytest.param(
            "set by an override is ignored",
            "a value set by an override is ignored, as one written in a file is",
            id="override-value",
        ),
    ],
)
def test_the_client_supplied_description_says_when_ash_sets_the_mark(
    phrase: str, says: str
) -> None:
    """The field's description says when ASH sets the mark, on each class with it.

    ASH marks a config entry when a client delivered a config file or sent config
    overrides and the entry matches none from an operator source
    (``apply_client_config_rules``), and every entry of a workspace policy file a
    client delivered (``workspace/resolver.py``). A value set by an override is
    cleared like one written in a file (``clear_client_supplied_marks``).
    Pydantic publishes the description into the schemas and the generated
    configuration reference, where a reader cannot see the code, so it says each
    of these. Each case reads the description on ``IgnorePathWithReason``, which
    declares the field, and on ``AshSuppression`` and ``AshExclusion``, which
    inherit it.
    """
    for model in (IgnorePathWithReason, AshSuppression, AshExclusion):
        where = model.__name__
        description = model.model_fields["client_supplied"].description
        # The controls: the description is found, is not empty and still names
        # the three kinds of entry, so a miss on the phrase is the wording and
        # not a lookup that found some other text.
        assert description, f"{where}: client_supplied has no description"
        assert "rule+path exclusions" in description, f"{where}: {description}"
        missing = f"{where} does not say that {says}: {description}"
        assert phrase in description, missing
