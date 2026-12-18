"""What the plugin module READMEs say of who can load the module, held to the code.

dependency-check, ggshield, KICS and Kingfisher send data off the host, so
``config/plugin_module_trust.OFF_HOST_PLUGIN_SENDS`` lists their packages and a config
the operator did not write cannot add them. The README beside each module says so in its
"Enabling" section. A config file inside the scanned tree or any git checkout has its
``ash_plugin_modules`` entry for the package dropped with a warning, and with
``fail_on_incomplete_scanners`` on, the default, the scan reports itself incomplete,
naming the entry. A config an MCP client delivers with such an entry is refused whole
under the server's default policy.

Each test pins one claim, in two halves, as tests/unit/docs/test_page_claims.py does:
the sentence is on the README, with whitespace collapsed and link targets dropped, so
rewrapping a paragraph changes nothing, and the code that makes it true does what it
says. Code the tests need is imported inside each test, so a module that does not exist
yet fails its tests and not the file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.docs.test_page_claims import REPO_ROOT, _normalize

#: (the README, relative to the repository root; the plugin package it is about).
_PLUGIN_READMES = [
    pytest.param(
        "automated_security_helper/plugin_modules/ash_kics_plugins/README.md",
        "automated_security_helper.plugin_modules.ash_kics_plugins",
        id="kics",
    ),
    pytest.param(
        "automated_security_helper/plugin_modules/ash_dependency_check_plugins/README.md",
        "automated_security_helper.plugin_modules.ash_dependency_check_plugins",
        id="dependency_check",
    ),
    pytest.param(
        "automated_security_helper/plugin_modules/ash_ggshield_plugins/README.md",
        "automated_security_helper.plugin_modules.ash_ggshield_plugins",
        id="ggshield",
    ),
    pytest.param(
        "automated_security_helper/plugin_modules/ash_kingfisher_plugins/README.md",
        "automated_security_helper.plugin_modules.ash_kingfisher_plugins",
        id="kingfisher",
    ),
]

#: What each README's "Enabling" section says of a config file inside the scanned tree
#: or any git checkout, and of a config an MCP client delivers.
_IN_TREE_SENTENCE = _normalize(
    "A config file inside the scanned tree or any git checkout, such as the "
    "repository's own `.ash/.ash.yaml`, cannot: an `ash_plugin_modules` entry "
    "there that names the package, or a module inside it, is dropped with a "
    "warning, and the scan reports itself incomplete, naming the entry (with "
    "`fail_on_incomplete_scanners` on, the default)."
)
_DELIVERED_SENTENCE = _normalize(
    "A config an MCP client delivers with such an entry is refused whole under "
    "the server's default policy."
)


def _readme_text(readme: str) -> str:
    """The README at ``readme``, relative to the repository root, normalized."""
    return _normalize((REPO_ROOT / readme).read_text(encoding="utf-8"))


@pytest.mark.parametrize("readme, package", _PLUGIN_READMES)
@pytest.mark.unit
def test_a_plugin_readme_says_a_trees_entry_is_dropped_and_a_delivered_config_is_refused_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, readme: str, package: str
) -> None:
    """The four READMEs (the paragraph of "Enabling" that says only the operator can
    load the module): a config file inside the scanned tree or any git checkout has
    its entry for the package dropped with a warning, and the scan reports itself
    incomplete, naming the entry, with ``fail_on_incomplete_scanners`` on, the default.
    A config an MCP client delivers with such an entry is refused whole under the
    server's default policy.

    The code half is the route a delivered file takes,
    ``apply_client_config_rules``, with the shipped policy and
    ``DENIED_FIELD_HANDLING`` at its default ("refuse"): the whole config is refused,
    naming the field. The in-tree half's code is pinned by
    ``test_an_off_host_plugin_page_says_a_trees_config_entry_is_dropped_and_the_scan_incomplete``
    in tests/unit/docs/test_page_claims.py, which reads the record
    ``confine_plugin_modules`` keeps and the verdict ``scan_incompleteness`` draws from
    it with the gate on and with it off, so it is not probed again here.
    """
    from automated_security_helper.config.ash_config import AshConfig
    from automated_security_helper.config.client_config_policy import (
        apply_client_config_rules,
        rules_from,
    )
    from automated_security_helper.core.exceptions import ASHConfigFieldDeniedError

    text = _readme_text(readme)
    for sentence in (_IN_TREE_SENTENCE, _DELIVERED_SENTENCE):
        assert sentence in text, (
            f"{readme} no longer says what this test pins:\n  pinned: {sentence}"
        )

    # The route a delivered file takes: ``resolve_config`` and the MCP tools call
    # ``apply_client_config_rules`` for a file under the MCP workspace root, and with
    # the shipped policy and ``DENIED_FIELD_HANDLING`` at its default the whole config
    # is refused, naming the field.
    root = tmp_path / "ash-mcp"
    delivered = root / "session-a" / "source" / "ash.yaml"
    delivered.parent.mkdir(parents=True)
    delivered.write_text("", encoding="utf-8")
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(root))
    server = AshConfig.model_validate({})
    with pytest.raises(ASHConfigFieldDeniedError) as refused:
        apply_client_config_rules(
            server,
            {delivered: {"ash_plugin_modules": [package]}},
            rules=rules_from(server),
            trusted_config_path=None,
            source_dir=None,
            permit_base=None,
            scanned_root=tmp_path,
        )
    assert "ash_plugin_modules" in str(refused.value), str(refused.value)
    # The reason's fixed tail. How the refused entry is labelled inside the reason
    # is the policy's own text and is not pinned here.
    assert "which a delivered config may not" in str(refused.value), str(refused.value)


@pytest.mark.parametrize("readme, package", _PLUGIN_READMES)
@pytest.mark.unit
def test_no_plugin_readme_still_says_a_delivered_entry_is_only_ignored(
    readme: str, package: str
) -> None:
    """The four READMEs do not say the entry "is ignored with a warning", and do not say
    a config an MCP client delivers shares the fate of one inside the tree.

    A delivered config is refused, not ignored, and an entry in a config inside the
    tree is dropped and also reported, so that clause is wrong for both, and a README
    that held it beside the current sentences would say two things about one entry.
    """
    text = _readme_text(readme)
    assert "or one an MCP client delivers, cannot" not in text
    assert "is ignored with a warning" not in text
